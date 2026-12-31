package main

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/uptrace/bun"
	"golang.org/x/crypto/ssh"
)

const connectTimeout = 10 * time.Second

type SSHKey struct {
	bun.BaseModel `bun:"table:ssh_keys"`

	ID            int64 `bun:",pk,autoincrement"`
	Name          string
	PublicKey     string // authorized_keys format
	PrivateKeyEnc []byte
	CreatedAt     time.Time `bun:",nullzero"`
	Hosts         []*Host   `bun:"rel:has-many,join:id=ssh_key_id"`
}

type Host struct {
	bun.BaseModel `bun:"table:hosts"`

	ID       int64 `bun:",pk,autoincrement"`
	Name     string
	Address  string
	Port     int
	SSHKeyID int64   `bun:"ssh_key_id"`
	HostKey  string  // authorized_keys format; empty until an admin confirms it
	SSHKey   *SSHKey `bun:"rel:belongs-to,join:ssh_key_id=id"`
}

func (k *SSHKey) Fingerprint() string { return fingerprint(k.PublicKey) }
func (h *Host) Fingerprint() string   { return fingerprint(h.HostKey) }
func (h *Host) Endpoint() string      { return net.JoinHostPort(h.Address, strconv.Itoa(h.Port)) }

func fingerprint(authorizedKey string) string {
	k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(authorizedKey))
	if err != nil {
		return ""
	}
	return ssh.FingerprintSHA256(k)
}

func marshalKey(k ssh.PublicKey) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
}

// loadMasterKey returns the cipher that protects private keys in the database.
func loadMasterKey(s string) (cipher.AEAD, error) {
	key, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(key) != 32 {
		return nil, errors.New("EMPEROR_MASTER_KEY must be 32 random bytes in base64 (run `task env`)")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

// setPrivateKey fills in the public key and the encrypted private key.
// The public key is authenticated too, so rows can't be mixed up unnoticed.
func (a *app) setPrivateKey(k *SSHKey, private any) error {
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		return err
	}
	block, err := ssh.MarshalPrivateKey(private, "")
	if err != nil {
		return err
	}
	k.PublicKey = marshalKey(signer.PublicKey())
	k.PrivateKeyEnc = a.master.Seal(nil, nil, pem.EncodeToMemory(block), []byte(k.PublicKey))
	return nil
}

func (a *app) signer(k *SSHKey) (ssh.Signer, error) {
	plain, err := a.master.Open(nil, nil, k.PrivateKeyEnc, []byte(k.PublicKey))
	if err != nil {
		return nil, fmt.Errorf("SSH key %q can't be decrypted: EMPEROR_MASTER_KEY is not the one it was saved with", k.Name)
	}
	return ssh.ParsePrivateKey(plain)
}

func generateKey() any {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err) // crypto/rand never fails
	}
	return private
}

func importKey(text, passphrase string) (any, error) {
	data := []byte(strings.TrimSpace(strings.ReplaceAll(text, "\r\n", "\n")) + "\n")
	key, err := ssh.ParseRawPrivateKey(data)
	var locked *ssh.PassphraseMissingError
	if errors.As(err, &locked) {
		if passphrase == "" {
			return nil, userError("This key has a passphrase. Please enter it too.")
		}
		if key, err = ssh.ParseRawPrivateKeyWithPassphrase(data, []byte(passphrase)); err != nil {
			return nil, userError("The key could not be opened. Please check the passphrase.")
		}
	}
	if err != nil {
		return nil, userError("That isn't a private key we can read. Paste the whole file, including the BEGIN and END lines.")
	}
	if r, ok := key.(*rsa.PrivateKey); ok && r.N.BitLen() < 2048 {
		return nil, userError("This RSA key is too short to be safe. Please use at least 2048 bits, or generate a new key here.")
	}
	return key, nil
}

// handshake connects and authenticates. Cancelling ctx closes the connection.
func handshake(ctx context.Context, h *Host, config *ssh.ClientConfig) (*ssh.Client, error) {
	d := net.Dialer{Timeout: connectTimeout}
	conn, err := d.DialContext(ctx, "tcp", h.Endpoint())
	if err != nil {
		return nil, err
	}
	context.AfterFunc(ctx, func() { conn.Close() })
	conn.SetDeadline(time.Now().Add(connectTimeout))
	c, chans, reqs, err := ssh.NewClientConn(conn, h.Endpoint(), config)
	if err != nil {
		conn.Close()
		return nil, err
	}
	conn.SetDeadline(time.Time{})
	return ssh.NewClient(c, chans, reqs), nil
}

// dial logs in as user, but only if the host proves it has the key an admin confirmed.
func (a *app) dial(ctx context.Context, h *Host, user string) (*ssh.Client, error) {
	if h.HostKey == "" {
		return nil, userError("An admin has not confirmed this host's identity yet.")
	}
	pinned, _, _, _, err := ssh.ParseAuthorizedKey([]byte(h.HostKey))
	if err != nil {
		return nil, err
	}
	signer, err := a.signer(h.SSHKey)
	if err != nil {
		return nil, err
	}
	algorithms := []string{pinned.Type()}
	if pinned.Type() == ssh.KeyAlgoRSA {
		algorithms = []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}
	}
	mismatch := false
	client, err := handshake(ctx, h, &ssh.ClientConfig{
		User:              user,
		Auth:              []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyAlgorithms: algorithms,
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			if marshalKey(key) != marshalKey(pinned) {
				mismatch = true
				return errors.New("host key changed")
			}
			return nil
		},
	})
	var noCommon *ssh.AlgorithmNegotiationError
	var network net.Error
	switch {
	case err == nil:
		return client, nil
	case mismatch, errors.As(err, &noCommon):
		return nil, userError("Stopped for safety: this host's identity is not the one an admin confirmed. It may have been reinstalled, or something may be impersonating it. Please tell an admin.")
	case strings.Contains(err.Error(), "unable to authenticate"):
		return nil, userError(fmt.Sprintf("The host refused the login as %s. Its SSH key may not be authorised for that user.", user))
	case errors.As(err, &network):
		return nil, userError("The host could not be reached. It may be off, or the address may be wrong.")
	}
	return nil, userError("The connection to the host failed: " + err.Error())
}

// scanHostKey asks a host for its key without logging in.
func scanHostKey(ctx context.Context, h *Host) (string, error) {
	var found string
	_, err := handshake(ctx, h, &ssh.ClientConfig{
		User: "emperor",
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			found = marshalKey(key)
			return errors.New("only looking")
		},
	})
	if found == "" {
		return "", userError(fmt.Sprintf("Could not read the key of %s: %v", h.Endpoint(), err))
	}
	return found, nil
}

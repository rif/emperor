<p align="center"><img src="src/static/icon.svg" alt="" width="72"></p>
<h1 align="center">Emperor</h1>
<p align="center">Let your support team run the right Linux commands, on the right servers, without giving them a terminal.</p>

![A support person's start page, with a card for each command they can run](docs/home.png)

Support often needs something small from a server: is it up, what happened to this order, is the disk full? Usually that means interrupting an engineer or handing out SSH access. With Emperor, an admin writes the command once, and support staff get a simple form for it.

> [!WARNING]
> Emperor is new and not ready for a public server yet. It runs on localhost over plain HTTP. See [Before you deploy](#before-you-deploy).

## What it does

- **Simple forms instead of a terminal.** People pick a command, fill in a few fields and choose the hosts.
- **Live results.** Commands run on several hosts at once, and the output appears as it arrives.
- **Access by group.** A group decides who can run which commands on which hosts. Server groups, such as "Web servers", add many hosts at once.
- **Tight control over input.** Each parameter is a fixed value, a choice from a list, a number with limits, or text that must match a pattern.
- **SSH keys in one place.** Generate or import keys, and assign one to each host. They are encrypted in the database.
- **A full record.** Who ran what, where and when, with the output.

## How it works

An admin writes a command and marks the parts people can fill in:

    grep -F {order} /var/log/shop/orders.log | tail -n {lines}

Here `{order}` must be 4 to 8 digits, and `{lines}` a number from 1 to 50. Support staff see this:

![A form asking for an order number, how many results, and which servers to use](docs/form.png)

And get the answer from every server they chose:

![The matching log lines from two servers](docs/results.png)

<details>
<summary>What the admin sees</summary>

![The command editor, with its parameters and a preview of what the host will receive](docs/editor.png)

</details>

## Try it

You need Go, Podman and [Task](https://taskfile.dev). On Arch Linux, Task is called `go-task`.

    task env     # create .env with a fresh master key
    task db      # start Postgres and create the tables (asks before creating them)
    task admin -- -email you@example.com -name "Your Name"   # prints a temporary password
    task serve   # http://127.0.0.1:8090

Then sign in and set things up in this order:

1. **SSH keys:** generate one or import one, and add its public line to `~/.ssh/authorized_keys` on your hosts, for every user that commands will run as.
2. **Hosts:** add each machine with its key. Read the host's own key and confirm that it matches. Nothing runs there before that. If you have many, collect them in **Server groups**.
3. **Commands:** write the command with a `{name}` wherever something can be filled in, and describe each parameter. Every command has its own SSH user (`root` unless you change it) and time limit.
4. **Users**, then **Groups:** everyone in a group can run all its commands on all its hosts. This includes admins: they need a group to run anything.

## Security

Emperor can run commands as `root` on your servers, so please read this part.

**What it does for you**

- Values are checked on the server and passed to the shell as one quoted word. A command with parameters is refused if it uses something quoting can't protect, such as backquotes, shell arithmetic, `[[`, `eval` or `let`.
- SSH private keys are encrypted with `EMPEROR_MASTER_KEY` from `.env`, and are never shown.
- A host whose key changes is refused until an admin confirms the new key.
- Passwords are hashed with Argon2id, login attempts are limited, and disabling a user signs them out at once.

**What you need to know**

- **Emperor can't check what a program does with a value.** A parameter passed to something that runs it as code (`bash -c {x}`, `python -c {x}`, `ssh host {x}`, `awk {x}`) gives support staff that power. Prefer lists and strict patterns, and an SSH user with few rights.
- **Back up the master key separately from the database.** Without it the SSH keys are lost. With both, anyone has them.
- **Output is kept for good**, and admins can read all of it. Avoid commands that print secrets.
- **A command may outlive its time limit.** Emperor disconnects and asks the host to stop it, but it may keep running there.

## Before you deploy

- Put HTTPS in front of it. Browsers refuse the login cookie without it.
- Make the login limiter read the visitor's address from your proxy (`tryLogin` in `src/auth.go`). Otherwise all visitors share one limit.
- Run only one copy at a time (`closeInterrupted` in `src/run.go`).

There is no two-factor login yet.

## Development

It is one Go program with server-rendered pages and a little plain JavaScript. It uses the standard library's router and templates, [Bun](https://bun.uptrace.dev) for Postgres, and [pgschema](https://www.pgschema.com) to update the database.

    task test    # needs a C compiler too, for the race detector
    task build   # a single binary in bin/emperor

To change the database, edit `schema.sql` and run `task db` again.

## License

[MIT](LICENSE)

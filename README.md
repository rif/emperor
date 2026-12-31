# Emperor

Lets support staff run commands on remote hosts from a simple web page. Admins decide which commands exist, what can be filled in, and who may run what where.

## Development

Needs Go, [Task](https://taskfile.dev) (`go-task` on Arch) and Podman. The tests also need a C compiler (for the race detector).

    task env     # create .env with a fresh master key
    task db      # start Postgres and apply schema.sql (asks first)
    task admin -- -email you@example.com -name "Your Name"   # prints a temporary password
    task serve   # http://127.0.0.1:8090
    task test

To change the database, edit `schema.sql` and run `task db` again.

## Setting it up

1. **SSH keys:** generate one or import one, and add its public line to `~/.ssh/authorized_keys` on your hosts, for every user that commands will run as.
2. **Hosts:** add each machine with its key. Read the host's own key and confirm that it matches; nothing runs there before that.
3. **Commands:** write the command with a `{name}` wherever something can be filled in, and describe each parameter. Every command has its own SSH user (`root` unless you change it) and time limit.
4. **Users**, then **Groups:** everyone in a group can run all its commands on all its hosts. This includes admins: they need a group to run anything.

Parameters can be a fixed value, a choice from a list, a number with limits, or text that must match a regular expression.

## Security

- Values are checked on the server and passed to the shell as one quoted word. Commands where quoting would not help (a parameter inside quotes, backquotes, shell arithmetic, `[[`, `eval`, `let`) are refused.
- **What Emperor can't check** is what a program does with a value. A parameter passed to something that runs it as code (`bash -c {x}`, `python -c {x}`, `ssh host {x}`, `awk {x}`) gives support staff that power. Prefer lists and strict patterns.
- SSH private keys are encrypted with `EMPEROR_MASTER_KEY` from `.env`. Back it up separately from the database: without it the keys are lost, and with both, anyone has them.
- A host whose key changes is refused until an admin confirms the new key.
- Results, including the full output, are kept for good, and admins can read all of them. Avoid commands that print secrets.
- When a command hits its time limit, Emperor disconnects and asks the host to stop it, but it may keep running there.

## Not ready for a server yet

The app listens on localhost over plain HTTP. Before deploying it needs HTTPS in front (browsers refuse the login cookie without it), the login limiter has to read the visitor's address from the proxy (`tryLogin` in `src/auth.go`), and only one copy may run at a time (`closeInterrupted` in `src/run.go`).

## License

[MIT](LICENSE)

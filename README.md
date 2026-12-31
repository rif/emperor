# Emperor

Lets support staff run commands on remote hosts from a simple web page. Admins decide which commands exist, what can be filled in, and who may run what where.

## Development

Needs Go, [Task](https://taskfile.dev) (`go-task` on Arch) and Podman. The tests also need a C compiler (for the race detector).

    task env     # create .env with a fresh master key
    task db      # start Postgres and apply schema.sql
    task serve   # http://127.0.0.1:8090
    task test

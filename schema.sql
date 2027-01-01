-- Desired state of the database. Edit this file, then run `task db` (pgschema works out the changes).

create table users (
  id bigint generated always as identity primary key,
  email text not null check (email = lower(email)),
  name text not null,
  password_hash text not null,
  must_change_password boolean not null default true,
  is_admin boolean not null default false,
  disabled boolean not null default false,
  created_at timestamptz not null default now(),
  constraint users_email_key unique (email)
);

create table sessions (
  token_hash bytea primary key, -- SHA-256 of the cookie, so a database leak does not leak logins
  user_id bigint not null references users (id) on delete cascade,
  expires_at timestamptz not null
);
create index sessions_user_id_idx on sessions (user_id);

create table ssh_keys (
  id bigint generated always as identity primary key,
  name text not null,
  public_key text not null,
  private_key_enc bytea not null, -- AES-256-GCM with EMPEROR_MASTER_KEY
  created_at timestamptz not null default now(),
  constraint ssh_keys_name_key unique (name)
);

create table hosts (
  id bigint generated always as identity primary key,
  name text not null,
  address text not null,
  port integer not null default 22 check (port between 1 and 65535),
  ssh_key_id bigint not null references ssh_keys (id) on delete restrict,
  host_key text not null default '', -- confirmed by an admin; empty means nothing may run here yet
  constraint hosts_name_key unique (name)
);
create index hosts_ssh_key_id_idx on hosts (ssh_key_id);

create table commands (
  id bigint generated always as identity primary key,
  name text not null,
  description text not null default '',
  template text not null,
  ssh_user text not null default 'root',
  timeout_seconds integer not null default 60 check (timeout_seconds between 1 and 3600),
  params jsonb not null default '[]',
  constraint commands_name_key unique (name)
);

create table groups (
  id bigint generated always as identity primary key,
  name text not null,
  description text not null default '',
  constraint groups_name_key unique (name)
);

create table group_users (
  group_id bigint not null references groups (id) on delete cascade,
  user_id bigint not null references users (id) on delete cascade,
  primary key (group_id, user_id)
);
create index group_users_user_id_idx on group_users (user_id);

create table group_commands (
  group_id bigint not null references groups (id) on delete cascade,
  command_id bigint not null references commands (id) on delete cascade,
  primary key (group_id, command_id)
);
create index group_commands_command_id_idx on group_commands (command_id);

create table group_hosts (
  group_id bigint not null references groups (id) on delete cascade,
  host_id bigint not null references hosts (id) on delete cascade,
  primary key (group_id, host_id)
);
create index group_hosts_host_id_idx on group_hosts (host_id);

-- A named set of hosts, so access can be given to all of them at once.
create table server_groups (
  id bigint generated always as identity primary key,
  name text not null,
  description text not null default '',
  constraint server_groups_name_key unique (name)
);

create table server_group_hosts (
  server_group_id bigint not null references server_groups (id) on delete cascade,
  host_id bigint not null references hosts (id) on delete cascade,
  primary key (server_group_id, host_id)
);
create index server_group_hosts_host_id_idx on server_group_hosts (host_id);

create table group_server_groups (
  group_id bigint not null references groups (id) on delete cascade,
  server_group_id bigint not null references server_groups (id) on delete cascade,
  primary key (group_id, server_group_id)
);
create index group_server_groups_server_group_id_idx on group_server_groups (server_group_id);

-- Every host a group reaches, directly or through a server group. Access checks use this.
create view group_all_hosts as
  select group_id, host_id from group_hosts
  union
  select l.group_id, h.host_id from group_server_groups l join server_group_hosts h on h.server_group_id = l.server_group_id;

-- History. Names are copied so a record survives edits and deletions of what it refers to.
create table runs (
  id bigint generated always as identity primary key,
  user_id bigint not null references users (id) on delete restrict,
  command_id bigint references commands (id) on delete set null,
  command_name text not null,
  command_line text not null,
  ssh_user text not null,
  created_at timestamptz not null default now()
);
create index runs_user_id_idx on runs (user_id, id);
create index runs_command_id_idx on runs (command_id);

create table run_hosts (
  id bigint generated always as identity primary key,
  run_id bigint not null references runs (id) on delete cascade,
  host_name text not null,
  address text not null,
  status text not null default 'running' check (status in ('running', 'ok', 'failed', 'error', 'timeout', 'interrupted')),
  exit_code integer,
  output text not null default '',
  truncated boolean not null default false,
  error text not null default '',
  finished_at timestamptz
);
create index run_hosts_run_id_idx on run_hosts (run_id);
create index run_hosts_running_idx on run_hosts (id) where status = 'running';

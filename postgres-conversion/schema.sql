create extension if not exists pgcrypto;

create table if not exists tenants (
    id uuid primary key default gen_random_uuid(),
    slug text not null unique,
    name text not null,
    status text not null default 'active',
    created_at timestamptz not null default now(),
    updated_at timestamptz not null default now()
);

create table if not exists archives (
    id uuid primary key default gen_random_uuid(),
    tenant_id uuid not null references tenants(id) on delete cascade,
    slug text not null,
    name text not null,
    description text,
    business_owner text,
    retention_policy text,
    legal_basis text,
    archived_date date,
    status text not null default 'Read Only',
    metadata jsonb not null default '{}'::jsonb,
    created_at timestamptz not null default now(),
    updated_at timestamptz not null default now(),
    unique (tenant_id, slug)
);

create table if not exists entities (
    id uuid primary key default gen_random_uuid(),
    tenant_id uuid not null references tenants(id) on delete cascade,
    archive_id uuid not null references archives(id) on delete cascade,
    slug text not null,
    label text not null,
    file_name text not null,
    schema jsonb not null default '{"fields": []}'::jsonb,
    relations jsonb not null default '[]'::jsonb,
    created_at timestamptz not null default now(),
    updated_at timestamptz not null default now(),
    unique (archive_id, slug),
    unique (archive_id, file_name)
);

create table if not exists records (
    id uuid primary key default gen_random_uuid(),
    tenant_id uuid not null references tenants(id) on delete cascade,
    archive_id uuid not null references archives(id) on delete cascade,
    entity_id uuid not null references entities(id) on delete cascade,
    data jsonb not null,
    created_at timestamptz not null default now(),
    updated_at timestamptz not null default now(),
    deleted_at timestamptz
);

create table if not exists import_jobs (
    id uuid primary key default gen_random_uuid(),
    tenant_id uuid not null references tenants(id) on delete cascade,
    archive_id uuid references archives(id) on delete set null,
    status text not null default 'completed',
    source_type text not null,
    file_name text,
    total_rows integer not null default 0,
    processed_rows integer not null default 0,
    error_count integer not null default 0,
    details jsonb not null default '{}'::jsonb,
    created_at timestamptz not null default now(),
    updated_at timestamptz not null default now()
);

create table if not exists audit_logs (
    id uuid primary key default gen_random_uuid(),
    tenant_id uuid references tenants(id) on delete set null,
    actor_user_id uuid,
    action text not null,
    resource_type text not null,
    resource_id text,
    details jsonb not null default '{}'::jsonb,
    ip_address inet,
    user_agent text,
    created_at timestamptz not null default now()
);

create index if not exists idx_archives_tenant on archives(tenant_id);
create index if not exists idx_entities_archive on entities(archive_id);
create index if not exists idx_records_entity on records(tenant_id, archive_id, entity_id) where deleted_at is null;
create index if not exists idx_records_data_gin on records using gin(data jsonb_path_ops);
create index if not exists idx_audit_logs_tenant_created on audit_logs(tenant_id, created_at desc);

insert into tenants (slug, name)
values ('local', 'Local Development')
on conflict (slug) do nothing;

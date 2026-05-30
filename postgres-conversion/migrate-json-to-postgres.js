require("dotenv").config();

const fs = require("fs");
const path = require("path");
const { Pool } = require("pg");

const pool = new Pool({ connectionString: process.env.DATABASE_URL });
const DEFAULT_TENANT_SLUG = process.env.DEFAULT_TENANT_SLUG || "local";
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, "data");
const ARCHIVES_FILE = path.join(DATA_DIR, "archives.json");
const ARCHIVES_ROOT = path.join(DATA_DIR, "archives");

function slugify(value) {
    return String(value || "")
        .trim()
        .toLowerCase()
        .replace(/\s+/g, "-")
        .replace(/[^a-z0-9-]/g, "")
        .replace(/-+/g, "-")
        .replace(/^-|-$/g, "");
}

function readJson(filePath) {
    return JSON.parse(fs.readFileSync(filePath, "utf8"));
}

async function getTenant(client) {
    const result = await client.query(
        "select * from tenants where slug = $1",
        [DEFAULT_TENANT_SLUG]
    );
    if (result.rows[0]) return result.rows[0];

    const created = await client.query(
        "insert into tenants (slug, name) values ($1, $2) returning *",
        [DEFAULT_TENANT_SLUG, "Local Development"]
    );
    return created.rows[0];
}

async function upsertArchive(client, tenantId, archive) {
    const result = await client.query(
        `insert into archives
            (tenant_id, slug, name, description, business_owner, retention_policy, legal_basis, archived_date, status, metadata)
         values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10::jsonb)
         on conflict (tenant_id, slug)
         do update set
            name = excluded.name,
            description = excluded.description,
            business_owner = excluded.business_owner,
            retention_policy = excluded.retention_policy,
            legal_basis = excluded.legal_basis,
            archived_date = excluded.archived_date,
            status = excluded.status,
            metadata = excluded.metadata,
            updated_at = now()
         returning *`,
        [
            tenantId,
            slugify(archive.id || archive.name),
            archive.name,
            archive.description || null,
            archive.businessOwner || null,
            archive.retentionPolicy || null,
            archive.legalBasis || null,
            archive.archivedDate || null,
            archive.status || "Read Only",
            JSON.stringify(archive.metadata || {})
        ]
    );
    return result.rows[0];
}

async function upsertEntity(client, tenantId, archiveRow, entityFileName, entityData) {
    const entitySlug = slugify(entityData.entity || path.basename(entityFileName, ".json"));
    const label = entityData.label || entityData.entity || entitySlug;
    const fields = Array.isArray(entityData.fields) ? entityData.fields : [];
    const records = Array.isArray(entityData.records) ? entityData.records : [];
    const relations = Array.isArray(entityData.relations) ? entityData.relations : [];

    const entityResult = await client.query(
        `insert into entities (tenant_id, archive_id, slug, label, file_name, schema, relations)
         values ($1,$2,$3,$4,$5,$6::jsonb,$7::jsonb)
         on conflict (archive_id, slug)
         do update set
            label = excluded.label,
            file_name = excluded.file_name,
            schema = excluded.schema,
            relations = excluded.relations,
            updated_at = now()
         returning *`,
        [
            tenantId,
            archiveRow.id,
            entitySlug,
            label,
            `${entitySlug}.json`,
            JSON.stringify({ fields }),
            JSON.stringify(relations)
        ]
    );

    const entityRow = entityResult.rows[0];
    await client.query("delete from records where entity_id = $1", [entityRow.id]);

    for (const record of records) {
        await client.query(
            `insert into records (tenant_id, archive_id, entity_id, data)
             values ($1,$2,$3,$4::jsonb)`,
            [tenantId, archiveRow.id, entityRow.id, JSON.stringify(record)]
        );
    }

    return { entity: entitySlug, records: records.length };
}

async function main() {
    if (!fs.existsSync(ARCHIVES_FILE)) {
        throw new Error(`Could not find ${ARCHIVES_FILE}. Set DATA_DIR=/path/to/data if needed.`);
    }

    const archivesData = readJson(ARCHIVES_FILE);
    const client = await pool.connect();

    try {
        await client.query("begin");
        const tenant = await getTenant(client);

        for (const archive of archivesData.archives || []) {
            const archiveRow = await upsertArchive(client, tenant.id, archive);
            console.log(`Archive: ${archive.name}`);

            for (const entity of archive.entities || []) {
                const filePath = path.join(ARCHIVES_ROOT, archive.id, entity.file);
                if (!fs.existsSync(filePath)) {
                    console.warn(`  Skipped missing file: ${filePath}`);
                    continue;
                }

                const entityData = readJson(filePath);
                const imported = await upsertEntity(client, tenant.id, archiveRow, entity.file, entityData);
                console.log(`  Entity: ${imported.entity} (${imported.records} records)`);
            }
        }

        await client.query("commit");
        console.log("Migration completed.");
    } catch (error) {
        await client.query("rollback");
        throw error;
    } finally {
        client.release();
        await pool.end();
    }
}

main().catch(error => {
    console.error(error);
    process.exit(1);
});

require("dotenv").config();

const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");
const cookieParser = require("cookie-parser");

const express = require("express");
const cors = require("cors");
const multer = require("multer");
const XLSX = require("xlsx");
const { Pool } = require("pg");
const path = require("path");
const fs = require("fs");
const fsp = fs.promises;
const crypto = require("crypto");

const app = express();
const PORT = process.env.PORT || 3001;
const DEFAULT_TENANT_SLUG = process.env.DEFAULT_TENANT_SLUG || "local";
const STORAGE_ROOT = process.env.FILE_STORAGE_ROOT || path.join(__dirname, "storage");

const pool = new Pool({
    host: process.env.DB_HOST || "localhost",
    port: Number(process.env.DB_PORT || 5432),
    database: process.env.DB_NAME || "archive_platform",
    user: process.env.DB_USER || "postgres",
    password: String(process.env.DB_PASSWORD || "")
});


app.use(cors({
    origin: [
        "http://localhost:3000",
        "http://127.0.0.1:3000"
    ],
    credentials: true
}));
app.use(express.json({ limit: "50mb" }));
app.use(cookieParser());

app.get("/", (req, res) => {
    res.json({ status: "ok", service: "archive-platform-api" });
});

const upload = multer({ storage: multer.memoryStorage() });

app.post("/api/auth/register", asyncRoute(async (req, res) => {
    const { email, password, name, tenantName } = req.body || {};

    if (!email || !password || !tenantName) {
        return res.status(400).json({
            error: "Email, password and tenantName are required"
        });
    }

    const passwordHash = await bcrypt.hash(password, 12);
    const tenantSlug = slugify(tenantName);

    const client = await pool.connect();

    try {
        await client.query("begin");

        const userResult = await client.query(
            `insert into users (email, password_hash, name)
             values ($1, $2, $3)
             returning id, email, name`,
            [email.toLowerCase(), passwordHash, name || null]
        );

        const tenantResult = await client.query(
            `insert into tenants (slug, name)
             values ($1, $2)
             returning *`,
            [tenantSlug, tenantName]
        );

        await client.query(
            `insert into tenant_users (tenant_id, user_id, role)
             values ($1, $2, $3)`,
            [tenantResult.rows[0].id, userResult.rows[0].id, "owner"]
        );

        await client.query("commit");

        const token = createToken(userResult.rows[0]);
        setAuthCookie(res, token);

        res.json({
            user: userResult.rows[0],
            tenant: tenantResult.rows[0]
        });
    } catch (error) {
        await client.query("rollback");

        if (error.code === "23505") {
            return res.status(409).json({
                error: "User or tenant already exists"
            });
        }

        throw error;
    } finally {
        client.release();
    }
}));

app.post("/api/auth/login", asyncRoute(async (req, res) => {
    const { email, password } = req.body || {};

    if (!email || !password) {
        return res.status(400).json({
            error: "Email and password are required"
        });
    }

    const result = await pool.query(
        "select * from users where email = $1",
        [email.toLowerCase()]
    );

    const user = result.rows[0];

    if (!user) {
        return res.status(401).json({ error: "Invalid email or password" });
    }

    const valid = await bcrypt.compare(password, user.password_hash);

    if (!valid) {
        return res.status(401).json({ error: "Invalid email or password" });
    }

    const token = createToken(user);
    setAuthCookie(res, token);

    res.json({
        user: {
            id: user.id,
            email: user.email,
            name: user.name
        }
    });
}));

app.post("/api/auth/logout", (req, res) => {
    res.clearCookie("auth_token");
    res.json({ success: true });
});

app.get("/api/auth/me", requireAuth, requireTenant, asyncRoute(async (req, res) => {
    res.json({
        user: req.user,
        tenant: {
            id: req.tenant.id,
            slug: req.tenant.slug,
            name: req.tenant.name,
            role: req.tenantRole
        }
    });
}));

function createToken(user) {
    return jwt.sign(
        {
            userId: user.id,
            email: user.email
        },
        process.env.JWT_SECRET,
        { expiresIn: "8h" }
    );
}

function setAuthCookie(res, token) {
    res.cookie("auth_token", token, {
        httpOnly: true,
        sameSite: "lax",
        secure: false,
        maxAge: 8 * 60 * 60 * 1000
    });
}

async function requireAuth(req, res, next) {
    try {
        const token =
            req.cookies?.auth_token ||
            req.headers.authorization?.replace("Bearer ", "");

        if (!token) {
            return res.status(401).json({ error: "Not authenticated" });
        }

        const payload = jwt.verify(token, process.env.JWT_SECRET);

        const userResult = await pool.query(
            "select id, email, name from users where id = $1",
            [payload.userId]
        );

        if (!userResult.rows[0]) {
            return res.status(401).json({ error: "Invalid user" });
        }

        req.user = userResult.rows[0];

        next();
    } catch (error) {
        return res.status(401).json({ error: "Invalid session" });
    }
}

async function requireTenant(req, res, next) {
    try {
        const result = await pool.query(
            `select
                t.*,
                tu.role
             from tenant_users tu
             join tenants t on t.id = tu.tenant_id
             where tu.user_id = $1
             order by tu.created_at asc
             limit 1`,
            [req.user.id]
        );

        if (!result.rows[0]) {
            return res.status(403).json({ error: "No tenant access" });
        }

        req.tenant = result.rows[0];
        req.tenantRole = result.rows[0].role;

        next();
    } catch (error) {
        next(error);
    }
}

function slugify(value) {
    return String(value || "")
        .trim()
        .toLowerCase()
        .replace(/\s+/g, "-")
        .replace(/[^a-z0-9-]/g, "")
        .replace(/-+/g, "-")
        .replace(/^-|-$/g, "");
}

function safeJsonParse(value, fallback = null) {
    if (!value) return fallback;
    try {
        return JSON.parse(value);
    } catch {
        return fallback;
    }
}

function inferFieldType(value) {
    if (typeof value === "number") return "number";
    if (typeof value === "boolean") return "boolean";

    if (typeof value === "string") {
        if (/^\d{4}-\d{2}-\d{2}/.test(value)) return "date";
        if (/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value)) return "email";
    }

    if (value && typeof value === "object") return "nested";
    return "text";
}

function inferFields(records) {
    if (!Array.isArray(records) || records.length === 0) return [];

    const keys = new Set();
    records.slice(0, 25).forEach(record => {
        if (record && typeof record === "object" && !Array.isArray(record)) {
            Object.keys(record).forEach(key => keys.add(key));
        }
    });

    return Array.from(keys).map(key => {
        const sample = records.find(record => record && record[key] !== undefined && record[key] !== "");
        return {
            name: key,
            label: key,
            type: inferFieldType(sample ? sample[key] : ""),
            width: 180,
            sortable: true
        };
    });
}

function normalizeField(field) {
    if (typeof field === "string") {
        return { name: field, label: field, type: "text", width: 180, sortable: true };
    }

    return {
        name: field.name,
        label: field.label || field.name,
        type: field.type || "text",
        width: field.width || 180,
        sortable: field.sortable !== false
    };
}


function getDefaultFileAreasForEntity(entitySlug = "") {
    const key = String(entitySlug || "").toLowerCase();

    if (key.includes("workflow") || key.includes("approval") || key.includes("step")) {
        return [{
            id: "workflow_evidence",
            label: "Workflow Evidence",
            context: "workflow_evidence",
            targetType: "record",
            relationType: "evidence",
            fieldName: null,
            matchField: key.includes("workflow") ? "WorkflowId" : null,
            displayMode: "embedded",
            allowedMimeTypes: []
        }];
    }

    return [{
        id: "attachments",
        label: "Attachments",
        context: "attachments",
        targetType: "record",
        relationType: "attachment",
        fieldName: null,
        matchField: null,
        displayMode: "tab",
        allowedMimeTypes: []
    }];
}

function getEntityFileAreas(schema = {}, entitySlug = "") {
    const configured = Array.isArray(schema.fileAreas) ? schema.fileAreas : [];

    if (configured.length) {
        return configured.map(area => ({
            id: slugify(area.id || area.context || area.label || "attachments"),
            label: area.label || area.id || "Attachments",
            context: area.context || area.id || "record_details",
            targetType: area.targetType || area.target_type || "record",
            relationType: area.relationType || area.relation_type || "attachment",
            fieldName: area.fieldName || area.field_name || null,
            matchField: area.matchField || area.match_field || null,
            displayMode: area.displayMode || area.display_mode || area.placement || "tab",
            allowedMimeTypes: Array.isArray(area.allowedMimeTypes) ? area.allowedMimeTypes : []
        }));
    }

    return getDefaultFileAreasForEntity(entitySlug);
}

function normalizeEntity({ entityId, entityName, fields, records, relations, fileAreas, metadata, originalFileName }) {
    const slug = slugify(entityId || entityName);

    return {
        entityId: slug,
        entityName: entityName || entityId,
        fileName: `${slug}.json`,
        originalFileName,
        fields: (fields && fields.length ? fields : inferFields(records)).map(normalizeField),
        records: Array.isArray(records) ? records : [],
        relations: Array.isArray(relations) ? relations : [],
        fileAreas: Array.isArray(fileAreas) ? fileAreas : [],
        metadata: metadata && typeof metadata === "object" ? metadata : {}
    };
}

function parseJsonEntityFile(file) {
    const originalFileName = file.originalname;
    const baseName = path.basename(originalFileName, path.extname(originalFileName));
    const parsed = JSON.parse(file.buffer.toString("utf8"));

    if (Array.isArray(parsed)) {
        return normalizeEntity({
            entityId: baseName,
            entityName: baseName,
            records: parsed,
            originalFileName
        });
    }

    return normalizeEntity({
        entityId: parsed.entity || baseName,
        entityName: parsed.label || parsed.entity || baseName,
        fields: parsed.fields,
        records: parsed.records || [],
        relations: parsed.relations || [],
        fileAreas: parsed.fileAreas || parsed.file_areas || [],
        metadata: parsed.metadata || {},
        originalFileName
    });
}

function parseExcelWorkbook(buffer) {
    const workbook = XLSX.read(buffer, { type: "buffer" });
    const entities = [];
    const explicitRelations = [];
    const fileAreasByEntity = new Map();

    workbook.SheetNames.forEach(sheetName => {
        const sheet = workbook.Sheets[sheetName];
        const rows = XLSX.utils.sheet_to_json(sheet, { defval: "" });

        if (sheetName === "_file_areas") {
            rows.forEach(row => {
                const entityKey = slugify(row.entity || row.Entity || "");
                const id = slugify(row.id || row.area || row.context || row.label || "attachments");
                if (!entityKey || !id) return;

                if (!fileAreasByEntity.has(entityKey)) {
                    fileAreasByEntity.set(entityKey, []);
                }

                fileAreasByEntity.get(entityKey).push({
                    id,
                    label: row.label || row.Label || id,
                    context: row.context || id,
                    targetType: row.targetType || row.target_type || "record",
                    relationType: row.relationType || row.relation_type || "attachment",
                    matchField: row.matchField || row.match_field || "",
                    allowedMimeTypes: String(row.allowedMimeTypes || row.allowed_mime_types || "")
                        .split(",")
                        .map(value => value.trim())
                        .filter(Boolean)
                });
            });
            return;
        }

        if (sheetName === "_relations") {
            rows.forEach(row => {
                if (!row.parent || !row.child || !row.localKey || !row.foreignKey) return;
                explicitRelations.push({
                    parent: slugify(row.parent),
                    child: slugify(row.child),
                    localKey: row.localKey,
                    foreignKey: row.foreignKey,
                    label: row.label || row.child
                });
            });
            return;
        }

        if (sheetName.startsWith("_") || sheetName === "README") return;
        if (!rows.length) return;

        const entityId = slugify(sheetName);

        entities.push(normalizeEntity({
            entityId: sheetName,
            entityName: sheetName,
            records: rows,
            fileAreas: fileAreasByEntity.get(entityId) || []
        }));
    });

    return { entities, explicitRelations };
}

function toAnalysisEntity(entity) {
    return {
        entity: entity.entityId,
        label: entity.entityName,
        fileName: entity.fileName,
        originalFileName: entity.originalFileName,
        recordCount: entity.records.length,
        fields: entity.fields.map(field => field.name),
        fileAreas: entity.fileAreas || [],
        records: entity.records
    };
}

function detectRelations(entities, explicitRelations = []) {
    const relations = [...explicitRelations];

    const normalize = value =>
        String(value || "")
            .toLowerCase()
            .replace(/[_\-\s]/g, "");

    const singularize = value => {
        const normalized = normalize(value);

        if (normalized.endsWith("ies")) {
            return normalized.slice(0, -3) + "y";
        }

        if (normalized.endsWith("s")) {
            return normalized.slice(0, -1);
        }

        return normalized;
    };

    const hasRelation = candidate => relations.some(existing =>
        existing.parent === candidate.parent &&
        existing.child === candidate.child &&
        existing.localKey === candidate.localKey &&
        existing.foreignKey === candidate.foreignKey
    );

    const isPrimaryKey = (entity, field) => {
        const entityName = singularize(entity.entity);
        const fieldName = normalize(field);

        return (
            fieldName === "id" ||
            fieldName === `${entityName}id` ||
            fieldName === `${entityName}uuid` ||
            fieldName === `${entityName}key`
        );
    };

    const isForeignKeyTo = (parentEntity, field) => {
        const parentName = singularize(parentEntity.entity);
        const fieldName = normalize(field);

        return (
            fieldName === `${parentName}id` ||
            fieldName === `${parentName}uuid` ||
            fieldName === `${parentName}key`
        );
    };

    entities.forEach(parent => {
        entities.forEach(child => {
            if (parent.entity === child.entity) {
                return;
            }

            const parentPrimaryKeys = parent.fields.filter(field =>
                isPrimaryKey(parent, field)
            );

            if (parentPrimaryKeys.length === 0) {
                return;
            }

            parentPrimaryKeys.forEach(parentField => {
                child.fields.forEach(childField => {
                    if (!isForeignKeyTo(parent, childField)) {
                        return;
                    }

                    const relation = {
                        parent: parent.entity,
                        child: child.entity,
                        localKey: parentField,
                        foreignKey: childField,
                        label: child.label
                    };

                    if (!hasRelation(relation)) {
                        relations.push(relation);
                    }
                });
            });
        });
    });

    return relations;
}

function mapArchive(row, entities = []) {
    return {
        id: row.slug,
        name: row.name,
        description: row.description || "",
        businessOwner: row.business_owner || "",
        retentionPolicy: row.retention_policy || "",
        legalBasis: row.legal_basis || "",
        archivedDate: row.archived_date ? row.archived_date.toISOString().slice(0, 10) : "",
        status: row.status,
        entities
    };
}

function mapEntitySummary(row) {
    return {
        id: row.slug,
        label: row.label,
        file: row.file_name
    };
}

function mapEntityDetails(entityRow, recordRows) {
    return {
        entity: entityRow.slug,
        label: entityRow.label,
        fields: entityRow.schema.fields || [],
        fileAreas: getEntityFileAreas(entityRow.schema || {}, entityRow.slug),
        records: recordRows.map(row => ({ ...row.data, __recordId: row.id })),
        relations: entityRow.relations || []
    };
}

async function getDefaultTenant(client = pool) {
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

async function getArchiveBySlug(client, tenantId, archiveSlug) {
    const result = await client.query(
        "select * from archives where tenant_id = $1 and slug = $2",
        [tenantId, slugify(archiveSlug)]
    );
    return result.rows[0];
}

async function upsertEntity(client, tenantId, archiveId, entity) {
    const result = await client.query(
        `insert into entities (tenant_id, archive_id, slug, label, file_name, schema, relations)
         values ($1, $2, $3, $4, $5, $6::jsonb, $7::jsonb)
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
            archiveId,
            entity.entityId,
            entity.entityName,
            entity.fileName,
            JSON.stringify({
                fields: entity.fields,
                fileAreas: entity.fileAreas || [],
                metadata: entity.metadata || {}
            }),
            JSON.stringify(entity.relations || [])
        ]
    );

    const entityRow = result.rows[0];

    await client.query("delete from records where entity_id = $1", [entityRow.id]);

    for (const record of entity.records) {
        await client.query(
            `insert into records (tenant_id, archive_id, entity_id, data)
             values ($1, $2, $3, $4::jsonb)`,
            [tenantId, archiveId, entityRow.id, JSON.stringify(record)]
        );
    }

    return entityRow;
}

function relationToStoredRelation(relation) {
    return {
        type: "child",
        entity: relation.child,
        file: `${relation.child}.json`,
        foreignKey: relation.foreignKey,
        localKey: relation.localKey,
        label: relation.label || relation.child
    };
}

async function applyRelations(client, tenantId, archiveId, relations) {
    for (const relation of relations) {
        const parent = await client.query(
            `select * from entities
             where tenant_id = $1 and archive_id = $2 and slug = $3`,
            [tenantId, archiveId, relation.parent]
        );

        const parentEntity = parent.rows[0];
        if (!parentEntity) continue;

        const existingRelations = Array.isArray(parentEntity.relations)
            ? parentEntity.relations
            : [];

        const exists = existingRelations.some(existing =>
            existing.entity === relation.child &&
            existing.localKey === relation.localKey &&
            existing.foreignKey === relation.foreignKey
        );

        if (exists) continue;

        existingRelations.push(relationToStoredRelation(relation));

        await client.query(
            "update entities set relations = $1::jsonb, updated_at = now() where id = $2",
            [JSON.stringify(existingRelations), parentEntity.id]
        );
    }
}

async function logAudit(client, req, tenantId, action, resourceType, resourceId, details = {}) {
    await client.query(
        `insert into audit_logs (tenant_id, action, resource_type, resource_id, details, ip_address, user_agent)
         values ($1, $2, $3, $4, $5::jsonb, $6, $7)`,
        [
            tenantId,
            action,
            resourceType,
            resourceId,
            JSON.stringify(details),
            req.ip || null,
            req.get("user-agent") || null
        ]
    );
}


function sha256Buffer(buffer) {
    return crypto
        .createHash("sha256")
        .update(buffer)
        .digest("hex");
}

function safeStorageName(originalName) {
    const extension = path.extname(originalName || "").toLowerCase();
    return `${crypto.randomUUID()}${extension}`;
}

async function ensureStorageDirectory(storageKey) {
    const fullPath = path.join(STORAGE_ROOT, storageKey);
    await fsp.mkdir(path.dirname(fullPath), { recursive: true });
    return fullPath;
}


function normalizePathKey(value) {
    return String(value || "")
        .replace(/\\/g, "/")
        .replace(/^\/+/, "")
        .replace(/\/+/g, "/")
        .trim()
        .toLowerCase();
}

function pathLookupKeys(value) {
    const normalized = normalizePathKey(value);

    if (!normalized) {
        return [];
    }

    const parts = normalized.split("/").filter(Boolean);
    const keys = new Set([normalized]);

    for (let i = 1; i < parts.length; i++) {
        keys.add(parts.slice(i).join("/"));
    }

    keys.add(parts[parts.length - 1]);

    return Array.from(keys);
}

function getIndexedBodyValue(value, index) {
    if (Array.isArray(value)) {
        return value[index] || "";
    }

    return value || "";
}

function parseAttachmentManifest(manifestFile) {
    if (!manifestFile) {
        return [];
    }

    const name = String(manifestFile.originalname || "").toLowerCase();

    if (name.endsWith(".json")) {
        const parsed = JSON.parse(manifestFile.buffer.toString("utf8"));
        return Array.isArray(parsed) ? parsed : (parsed.files || parsed.attachments || []);
    }

    const workbook = XLSX.read(manifestFile.buffer, { type: "buffer" });
    const firstSheet = workbook.Sheets[workbook.SheetNames[0]];
    return XLSX.utils.sheet_to_json(firstSheet, { defval: "" });
}

function mapFileLink(row) {
    return {
        linkId: row.link_id,
        fileId: row.file_id,
        targetType: row.target_type,
        targetId: row.target_id,
        entitySlug: row.entity_slug,
        recordId: row.record_id,
        fieldName: row.field_name,
        context: row.context,
        relationType: row.relation_type,
        createdAt: row.created_at,
        originalName: row.original_name,
        mimeType: row.mime_type,
        fileSize: row.file_size,
        checksumSha256: row.checksum_sha256,
        uploadedAt: row.uploaded_at
    };
}

function asyncRoute(handler) {
    return (req, res, next) => Promise.resolve(handler(req, res, next)).catch(next);
}


app.get(
    "/api/archives",
    requireAuth,
    requireTenant,
    asyncRoute(async (req, res) => {
        const tenant = req.tenant;

        const archivesResult = await pool.query(
            "select * from archives where tenant_id = $1 order by created_at asc",
            [tenant.id]
        );

        const entityResult = await pool.query(
            `select e.*, a.slug as archive_slug
             from entities e
             join archives a on a.id = e.archive_id
             where e.tenant_id = $1
             order by e.created_at asc`,
            [tenant.id]
        );

        const entitiesByArchive = new Map();

        entityResult.rows.forEach(row => {
            if (!entitiesByArchive.has(row.archive_slug)) {
                entitiesByArchive.set(row.archive_slug, []);
            }

            entitiesByArchive
                .get(row.archive_slug)
                .push(mapEntitySummary(row));
        });

        res.json({
            archives: archivesResult.rows.map(row =>
                mapArchive(row, entitiesByArchive.get(row.slug) || [])
            )
        });
    })
);

app.post(
    "/api/archives",
    requireAuth,
    requireTenant,
    asyncRoute(async (req, res) => {
        const tenant = req.tenant;
        const body = req.body || {};
        const archiveSlug = slugify(body.id || body.name);

        if (!archiveSlug || !body.name) {
            return res.status(400).json({
                error: "Archive id and name are required"
            });
        }

        const client = await pool.connect();

        try {
            await client.query("begin");

            const result = await client.query(
                `insert into archives
                    (tenant_id, slug, name, description, business_owner, retention_policy, legal_basis, archived_date, status, metadata)
                 values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10::jsonb)
                 returning *`,
                [
                    tenant.id,
                    archiveSlug,
                    body.name,
                    body.description || null,
                    body.businessOwner || null,
                    body.retentionPolicy || null,
                    body.legalBasis || null,
                    body.archivedDate || null,
                    body.status || "Read Only",
                    JSON.stringify(body.metadata || {})
                ]
            );

            await logAudit(
                client,
                req,
                tenant.id,
                "archive.create",
                "archive",
                archiveSlug,
                { name: body.name }
            );

            await client.query("commit");

            res.json(mapArchive(result.rows[0], []));
        } catch (error) {
            await client.query("rollback");

            if (error.code === "23505") {
                return res.status(409).json({
                    error: "Archive already exists"
                });
            }

            throw error;
        } finally {
            client.release();
        }
    })
);


app.get(
    "/api/archives/:archiveId/entities/:fileName/records",
    requireAuth,
    requireTenant,
    asyncRoute(async (req, res) => {
        const tenant = req.tenant;

        const archive = await getArchiveBySlug(
            pool,
            tenant.id,
            req.params.archiveId
        );

        if (!archive) {
            return res.status(404).json({ error: "Archive not found" });
        }

        const fileName = path.basename(req.params.fileName);

        const entityResult = await pool.query(
            `select * from entities
             where tenant_id = $1
             and archive_id = $2
             and file_name = $3`,
            [tenant.id, archive.id, fileName]
        );

        const entity = entityResult.rows[0];

        if (!entity) {
            return res.status(404).json({ error: "Entity not found" });
        }

        const limit = Math.min(
            Math.max(parseInt(req.query.limit || "100", 10) || 100, 1),
            500
        );

        const offset = Math.max(
            parseInt(req.query.offset || "0", 10) || 0,
            0
        );

        const search = String(req.query.search || "").trim().toLowerCase();
        const sortField = String(req.query.sortField || "").trim();
        const sortDirection = req.query.sortDirection === "desc" ? "desc" : "asc";

        let filters = {};

        if (req.query.filters) {
            filters = safeJsonParse(req.query.filters, {});
        }

        const fields = entity.schema?.fields || [];
        const allowedFields = new Set(fields.map(field => field.name));

        const params = [tenant.id, archive.id, entity.id];
        const where = [
            "tenant_id = $1",
            "archive_id = $2",
            "entity_id = $3",
            "deleted_at is null"
        ];

        if (search) {
            params.push(`%${search}%`);
            where.push(`lower(data::text) like $${params.length}`);
        }

        Object.entries(filters || {}).forEach(([fieldName, value]) => {
            const filterValue = String(value || "").trim().toLowerCase();

            if (!filterValue || !allowedFields.has(fieldName)) {
                return;
            }

            params.push(fieldName);
            const fieldParam = params.length;

            params.push(`%${filterValue}%`);
            const valueParam = params.length;

            where.push(
                `lower(coalesce(data ->> $${fieldParam}, '')) like $${valueParam}`
            );
        });

        const whereSql = where.join(" and ");

        let orderSql = "created_at asc, id asc";

        if (sortField && allowedFields.has(sortField)) {
            params.push(sortField);
            const sortParam = params.length;

            orderSql = `
                lower(coalesce(data ->> $${sortParam}, '')) ${sortDirection}
                nulls last,
                id asc
            `;
        }

        const countSql = `
            select count(*)::int as total
            from records
            where ${whereSql}
        `;

        const recordsSql = `
            select id, data
            from records
            where ${whereSql}
            order by ${orderSql}
            limit $${params.length + 1}
            offset $${params.length + 2}
        `;

        const [countResult, recordResult] = await Promise.all([
            pool.query(countSql, params),
            pool.query(recordsSql, [...params, limit, offset])
        ]);

        res.json({
            entity: entity.slug,
            label: entity.label,
            fields,
            fileAreas: getEntityFileAreas(entity.schema || {}),
            relations: entity.relations || [],
            total: countResult.rows[0]?.total || 0,
            offset,
            limit,
            records: recordResult.rows.map(row => ({
                ...row.data,
                __recordId: row.id
            }))
        });
    })
);

app.get(
    "/api/archives/:archiveId/entities/:fileName",
    requireAuth,
    requireTenant,
    asyncRoute(async (req, res) => {
        const tenant = req.tenant;
        const archive = await getArchiveBySlug(
            pool,
            tenant.id,
            req.params.archiveId
        );

        if (!archive) {
            return res.status(404).json({ error: "Archive not found" });
        }

        const entityResult = await pool.query(
            `select * from entities
             where tenant_id = $1
             and archive_id = $2
             and file_name = $3`,
            [tenant.id, archive.id, path.basename(req.params.fileName)]
        );

        const entity = entityResult.rows[0];

        if (!entity) {
            return res.status(404).json({ error: "Entity not found" });
        }

        const recordResult = await pool.query(
            `select data from records
             where tenant_id = $1
             and archive_id = $2
             and entity_id = $3
             and deleted_at is null
             order by created_at asc`,
            [tenant.id, archive.id, entity.id]
        );

        res.json(mapEntityDetails(entity, recordResult.rows));
    })
);

app.post(
    "/api/import/analyze",
    requireAuth,
    requireTenant,
    upload.array("files"),
    (req, res) => {
        if (!req.files || req.files.length === 0) {
            return res.status(400).json({ error: "No files uploaded" });
        }

        const entities = [];
        const skippedFiles = [];

        req.files.forEach(file => {
            try {
                entities.push(toAnalysisEntity(parseJsonEntityFile(file)));
            } catch (error) {
                skippedFiles.push({
                    file: file.originalname,
                    reason: error.message
                });
            }
        });

        res.json({
            entities,
            suggestedRelations: detectRelations(entities),
            skippedFiles
        });
    }
);

app.post(
    "/api/import/analyze-excel",
    requireAuth,
    requireTenant,
    upload.single("file"),
    (req, res) => {
        if (!req.file) {
            return res.status(400).json({ error: "No file uploaded" });
        }

        const { entities, explicitRelations } =
            parseExcelWorkbook(req.file.buffer);

        const analysisEntities =
            entities.map(toAnalysisEntity);

        res.json({
            entities: analysisEntities,
            suggestedRelations: explicitRelations.length
                ? explicitRelations
                : detectRelations(analysisEntities)
        });
    }
);

app.post(
    "/api/archives/:archiveId/upload-entity",
    requireAuth,
    requireTenant,
    asyncRoute(async (req, res) => {
        const tenant = req.tenant;
        const { entityName, records } = req.body || {};

        if (!entityName || !Array.isArray(records) || records.length === 0) {
            return res.status(400).json({
                error: "Entity name and records are required"
            });
        }

        const archive = await getArchiveBySlug(
            pool,
            tenant.id,
            req.params.archiveId
        );

        if (!archive) {
            return res.status(404).json({ error: "Archive not found" });
        }

        const entity = normalizeEntity({
            entityId: entityName,
            entityName,
            records
        });

        const client = await pool.connect();

        try {
            await client.query("begin");

            await upsertEntity(client, tenant.id, archive.id, entity);

            await logAudit(
                client,
                req,
                tenant.id,
                "entity.upload",
                "entity",
                entity.entityId,
                {
                    archive: archive.slug,
                    records: entity.records.length
                }
            );

            await client.query("commit");

            res.json({
                success: true,
                entity: entity.entityId
            });
        } catch (error) {
            await client.query("rollback");
            throw error;
        } finally {
            client.release();
        }
    })
);

app.post(
    "/api/archives/:archiveId/upload-entities",
    requireAuth,
    requireTenant,
    upload.array("files"),
    asyncRoute(async (req, res) => {
        const tenant = req.tenant;

        if (!req.files || req.files.length === 0) {
            return res.status(400).json({ error: "No files uploaded" });
        }

        const archive = await getArchiveBySlug(
            pool,
            tenant.id,
            req.params.archiveId
        );

        if (!archive) {
            return res.status(404).json({ error: "Archive not found" });
        }

        const suggestedRelations =
            safeJsonParse(req.body.suggestedRelations, []);

        const createdEntities = [];
        const createdEntityDetails = [];
        const skippedFiles = [];
        const parsedEntities = [];

        req.files.forEach(file => {
            try {
                const entity = parseJsonEntityFile(file);

                if (!entity.records.length) {
                    skippedFiles.push({
                        file: entity.originalFileName,
                        reason: "No records found"
                    });
                    return;
                }

                parsedEntities.push(entity);
            } catch (error) {
                skippedFiles.push({
                    file: file.originalname,
                    reason: error.message
                });
            }
        });

        const client = await pool.connect();

        try {
            await client.query("begin");

            for (const entity of parsedEntities) {
                await upsertEntity(client, tenant.id, archive.id, entity);
                createdEntities.push(entity.entityName);
                createdEntityDetails.push({
                    entity: entity.entityId,
                    label: entity.entityName,
                    fileName: entity.fileName,
                    records: entity.records.length
                });
            }

            await applyRelations(
                client,
                tenant.id,
                archive.id,
                suggestedRelations
            );

            await logAudit(
                client,
                req,
                tenant.id,
                "entities.import_json",
                "archive",
                archive.slug,
                {
                    createdEntities,
                    skippedFiles
                }
            );

            await client.query("commit");

            res.json({
                success: true,
                createdEntities,
                createdEntityDetails,
                skippedFiles
            });
        } catch (error) {
            await client.query("rollback");
            throw error;
        } finally {
            client.release();
        }
    })
);

app.post(
    "/api/archives/:archiveId/import-excel",
    requireAuth,
    requireTenant,
    upload.single("file"),
    asyncRoute(async (req, res) => {
        const tenant = req.tenant;

        if (!req.file) {
            return res.status(400).json({ error: "No file uploaded" });
        }

        const archive = await getArchiveBySlug(
            pool,
            tenant.id,
            req.params.archiveId
        );

        if (!archive) {
            return res.status(404).json({ error: "Archive not found" });
        }

        const suggestedRelations =
            safeJsonParse(req.body.suggestedRelations, []);

        const { entities } =
            parseExcelWorkbook(req.file.buffer);

        const createdEntities = [];
        const createdEntityDetails = [];
        const client = await pool.connect();

        try {
            await client.query("begin");

            for (const entity of entities) {
                if (!entity.records.length) {
                    continue;
                }

                await upsertEntity(client, tenant.id, archive.id, entity);
                createdEntities.push(entity.entityName);
                createdEntityDetails.push({
                    entity: entity.entityId,
                    label: entity.entityName,
                    fileName: entity.fileName,
                    records: entity.records.length
                });
            }

            await applyRelations(
                client,
                tenant.id,
                archive.id,
                suggestedRelations
            );

            await logAudit(
                client,
                req,
                tenant.id,
                "entities.import_excel",
                "archive",
                archive.slug,
                {
                    createdEntities,
                    file: req.file.originalname
                }
            );

            await client.query("commit");

            res.json({
                success: true,
                createdEntities,
                createdEntityDetails
            });
        } catch (error) {
            await client.query("rollback");
            throw error;
        } finally {
            client.release();
        }
    })
);

app.delete(
    "/api/archives/:archiveId",
    requireAuth,
    requireTenant,
    asyncRoute(async (req, res) => {
        const tenant = req.tenant;

        const archive = await getArchiveBySlug(
            pool,
            tenant.id,
            req.params.archiveId
        );

        if (!archive) {
            return res.status(404).json({ error: "Archive not found" });
        }

        const client = await pool.connect();

        try {
            await client.query("begin");

            await client.query(
                "delete from records where tenant_id = $1 and archive_id = $2",
                [tenant.id, archive.id]
            );

            await client.query(
                "delete from entities where tenant_id = $1 and archive_id = $2",
                [tenant.id, archive.id]
            );

            await client.query(
                "delete from archives where tenant_id = $1 and id = $2",
                [tenant.id, archive.id]
            );

            await client.query("commit");

            res.json({ success: true });
        } catch (error) {
            await client.query("rollback");
            throw error;
        } finally {
            client.release();
        }
    })
);

app.delete(
    "/api/archives/:archiveId/entities/:fileName",
    requireAuth,
    requireTenant,
    asyncRoute(async (req, res) => {
        const tenant = req.tenant;

        const archive = await getArchiveBySlug(
            pool,
            tenant.id,
            req.params.archiveId
        );

        if (!archive) {
            return res.status(404).json({ error: "Archive not found" });
        }

        const fileName = path.basename(req.params.fileName);

        const entityResult = await pool.query(
            `select * from entities
             where tenant_id = $1
             and archive_id = $2
             and file_name = $3`,
            [tenant.id, archive.id, fileName]
        );

        const entity = entityResult.rows[0];

        if (!entity) {
            return res.status(404).json({ error: "Entity not found" });
        }

        const client = await pool.connect();

        try {
            await client.query("begin");

            await client.query(
                `delete from records
                 where tenant_id = $1
                 and archive_id = $2
                 and entity_id = $3`,
                [tenant.id, archive.id, entity.id]
            );

            await client.query(
                `update entities
                 set relations = coalesce(
                    (
                        select jsonb_agg(relation)
                        from jsonb_array_elements(relations) relation
                        where relation->>'entity' <> $3
                        and relation->>'file' <> $4
                    ),
                    '[]'::jsonb
                 ),
                 updated_at = now()
                 where tenant_id = $1
                 and archive_id = $2`,
                [tenant.id, archive.id, entity.slug, entity.file_name]
            );

            await client.query(
                `delete from entities
                 where tenant_id = $1
                 and archive_id = $2
                 and id = $3`,
                [tenant.id, archive.id, entity.id]
            );

            await client.query("commit");

            res.json({ success: true });
        } catch (error) {
            await client.query("rollback");
            throw error;
        } finally {
            client.release();
        }
    })
);


app.post(
    "/api/archives/:archiveId/files/upload",
    requireAuth,
    requireTenant,
    upload.single("file"),
    asyncRoute(async (req, res) => {
        const tenant = req.tenant;

        if (!req.file) {
            return res.status(400).json({ error: "No file uploaded" });
        }

        const archive = await getArchiveBySlug(
            pool,
            tenant.id,
            req.params.archiveId
        );

        if (!archive) {
            return res.status(404).json({ error: "Archive not found" });
        }

        const originalName = path.basename(req.file.originalname || "file");
        const storageFileName = safeStorageName(originalName);
        const storageKey = path.join(
            tenant.slug,
            archive.slug,
            storageFileName
        );

        const checksum = sha256Buffer(req.file.buffer);
        const fullPath = await ensureStorageDirectory(storageKey);
        await fsp.writeFile(fullPath, req.file.buffer);

        const client = await pool.connect();

        try {
            await client.query("begin");

            const fileResult = await client.query(
                `insert into files
                    (tenant_id, archive_id, storage_key, original_name, mime_type, file_size, checksum_sha256, uploaded_by, metadata)
                 values ($1, $2, $3, $4, $5, $6, $7, $8, $9::jsonb)
                 returning *`,
                [
                    tenant.id,
                    archive.id,
                    storageKey,
                    originalName,
                    req.file.mimetype || null,
                    req.file.size || req.file.buffer.length,
                    checksum,
                    req.user.id,
                    JSON.stringify({})
                ]
            );

            const file = fileResult.rows[0];
            let link = null;

            if (req.body.targetType && req.body.targetId) {
                const linkResult = await client.query(
                    `insert into file_links
                        (tenant_id, archive_id, file_id, target_type, target_id, entity_slug, record_id, field_name, context, relation_type, created_by)
                     values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
                     returning *`,
                    [
                        tenant.id,
                        archive.id,
                        file.id,
                        req.body.targetType,
                        req.body.targetId,
                        req.body.entitySlug || null,
                        req.body.recordId || null,
                        req.body.fieldName || null,
                        req.body.context || null,
                        req.body.relationType || "attachment",
                        req.user.id
                    ]
                );
                link = linkResult.rows[0];
            }

            await logAudit(
                client,
                req,
                tenant.id,
                "file.upload",
                "file",
                file.id,
                {
                    archive: archive.slug,
                    originalName,
                    size: file.file_size,
                    linked: Boolean(link)
                }
            );

            await client.query("commit");

            res.json({
                fileId: file.id,
                linkId: link?.id || null,
                originalName: file.original_name,
                mimeType: file.mime_type,
                fileSize: file.file_size,
                checksumSha256: file.checksum_sha256
            });
        } catch (error) {
            await client.query("rollback");
            await fsp.unlink(fullPath).catch(() => {});
            throw error;
        } finally {
            client.release();
        }
    })
);

app.post(
    "/api/archives/:archiveId/files/link",
    requireAuth,
    requireTenant,
    asyncRoute(async (req, res) => {
        const tenant = req.tenant;
        const archive = await getArchiveBySlug(pool, tenant.id, req.params.archiveId);

        if (!archive) {
            return res.status(404).json({ error: "Archive not found" });
        }

        const {
            fileId,
            targetType,
            targetId,
            entitySlug,
            recordId,
            fieldName,
            context,
            relationType
        } = req.body || {};

        if (!fileId || !targetType || !targetId) {
            return res.status(400).json({
                error: "fileId, targetType and targetId are required"
            });
        }

        const fileResult = await pool.query(
            `select * from files
             where tenant_id = $1
             and archive_id = $2
             and id = $3
             and deleted_at is null`,
            [tenant.id, archive.id, fileId]
        );

        if (!fileResult.rows[0]) {
            return res.status(404).json({ error: "File not found" });
        }

        const result = await pool.query(
            `insert into file_links
                (tenant_id, archive_id, file_id, target_type, target_id, entity_slug, record_id, field_name, context, relation_type, created_by)
             values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
             returning *`,
            [
                tenant.id,
                archive.id,
                fileId,
                targetType,
                targetId,
                entitySlug || null,
                recordId || null,
                fieldName || null,
                context || null,
                relationType || "attachment",
                req.user.id
            ]
        );

        res.json({ success: true, linkId: result.rows[0].id });
    })
);

app.get(
    "/api/archives/:archiveId/files/links",
    requireAuth,
    requireTenant,
    asyncRoute(async (req, res) => {
        const tenant = req.tenant;
        const archive = await getArchiveBySlug(pool, tenant.id, req.params.archiveId);

        if (!archive) {
            return res.status(404).json({ error: "Archive not found" });
        }

        const targetType = String(req.query.targetType || "").trim();
        const targetId = String(req.query.targetId || "").trim();

        if (!targetType || !targetId) {
            return res.status(400).json({
                error: "targetType and targetId are required"
            });
        }

        const params = [tenant.id, archive.id, targetType, targetId];
        const where = [
            "fl.tenant_id = $1",
            "fl.archive_id = $2",
            "fl.target_type = $3",
            "fl.target_id = $4",
            "f.deleted_at is null"
        ];

        if (req.query.context) {
            params.push(String(req.query.context));
            where.push(`fl.context = $${params.length}`);
        }

        const result = await pool.query(
            `select
                fl.id as link_id,
                fl.file_id,
                fl.target_type,
                fl.target_id,
                fl.entity_slug,
                fl.record_id,
                fl.field_name,
                fl.context,
                fl.relation_type,
                fl.created_at,
                f.original_name,
                f.mime_type,
                f.file_size,
                f.checksum_sha256,
                f.uploaded_at
             from file_links fl
             join files f on f.id = fl.file_id
             where ${where.join(" and ")}
             order by fl.created_at desc`,
            params
        );

        res.json({ files: result.rows.map(mapFileLink) });
    })
);



async function ensureDocumentsEntityAndRelation(client, tenantId, archiveId, sourceEntity, matchField) {
    const documentsSlug = "documents";
    const documentsFileName = "documents.json";

    const baseFields = [
        { name: "DocumentId", label: "Document ID", type: "text", width: 220, sortable: true },
        { name: "File", label: "File", type: "file", width: 120, sortable: false },
        { name: "FileId", label: "File ID", type: "text", width: 260, sortable: true },
        { name: "FileName", label: "File Name", type: "text", width: 260, sortable: true },
        { name: "DocumentType", label: "Document Type", type: "text", width: 180, sortable: true },
        { name: "SourceEntity", label: "Source Entity", type: "text", width: 160, sortable: true },
        { name: "SourceRecordId", label: "Source Record ID", type: "text", width: 220, sortable: true },
        { name: "MatchField", label: "Match Field", type: "text", width: 160, sortable: true },
        { name: "MatchValue", label: "Match Value", type: "text", width: 180, sortable: true },
        { name: "MimeType", label: "Mime Type", type: "text", width: 160, sortable: true },
        { name: "FileSize", label: "File Size", type: "number", width: 120, sortable: true },
        { name: "UploadedAt", label: "Uploaded At", type: "date", width: 180, sortable: true },
        { name: "RelativePath", label: "Relative Path", type: "text", width: 260, sortable: true }
    ];

    if (matchField && !baseFields.some(field => field.name === matchField)) {
        baseFields.splice(4, 0, {
            name: matchField,
            label: matchField,
            type: "text",
            width: 180,
            sortable: true
        });
    }

    const existingResult = await client.query(
        `select * from entities
         where tenant_id = $1
         and archive_id = $2
         and slug = $3`,
        [tenantId, archiveId, documentsSlug]
    );

    let documentsEntity = existingResult.rows[0];
    let mergedFields = baseFields;

    if (documentsEntity) {
        const existingFields = Array.isArray(documentsEntity.schema?.fields)
            ? documentsEntity.schema.fields
            : [];

        const byName = new Map();
        [...existingFields, ...baseFields].forEach(field => {
            if (field?.name && !byName.has(field.name)) {
                byName.set(field.name, field);
            }
        });

        mergedFields = Array.from(byName.values());

        const updated = await client.query(
            `update entities
             set schema = $1::jsonb,
                 label = $2,
                 file_name = $3,
                 updated_at = now()
             where id = $4
             returning *`,
            [
                JSON.stringify({ fields: mergedFields }),
                "Documents",
                documentsFileName,
                documentsEntity.id
            ]
        );

        documentsEntity = updated.rows[0];
    } else {
        const created = await client.query(
            `insert into entities (tenant_id, archive_id, slug, label, file_name, schema, relations)
             values ($1, $2, $3, $4, $5, $6::jsonb, '[]'::jsonb)
             returning *`,
            [
                tenantId,
                archiveId,
                documentsSlug,
                "Documents",
                documentsFileName,
                JSON.stringify({ fields: mergedFields })
            ]
        );

        documentsEntity = created.rows[0];
    }

    if (matchField) {
        const existingRelations = Array.isArray(sourceEntity.relations)
            ? sourceEntity.relations
            : [];

        const relationExists = existingRelations.some(relation =>
            relation.entity === documentsSlug &&
            relation.localKey === matchField &&
            relation.foreignKey === matchField
        );

        if (!relationExists) {
            existingRelations.push({
                type: "child",
                entity: documentsSlug,
                file: documentsFileName,
                localKey: matchField,
                foreignKey: matchField,
                label: "Documents"
            });

            await client.query(
                `update entities
                 set relations = $1::jsonb,
                     updated_at = now()
                 where id = $2`,
                [JSON.stringify(existingRelations), sourceEntity.id]
            );

            sourceEntity.relations = existingRelations;
        }
    }

    return documentsEntity;
}

app.post(
    "/api/archives/:archiveId/entities/:fileName/files/bulk-upload",
    requireAuth,
    requireTenant,
    upload.fields([
        { name: "files", maxCount: 1000 },
        { name: "manifest", maxCount: 1 }
    ]),
    asyncRoute(async (req, res) => {
        const tenant = req.tenant;
        const archive = await getArchiveBySlug(pool, tenant.id, req.params.archiveId);

        if (!archive) {
            return res.status(404).json({ error: "Archive not found" });
        }

        const uploadedFiles = req.files?.files || [];
        const manifestFile = req.files?.manifest?.[0] || null;

        if (uploadedFiles.length === 0) {
            return res.status(400).json({ error: "No files uploaded" });
        }

        const fileName = path.basename(req.params.fileName);
        const entityResult = await pool.query(
            `select * from entities
             where tenant_id = $1
             and archive_id = $2
             and file_name = $3`,
            [tenant.id, archive.id, fileName]
        );

        const entity = entityResult.rows[0];

        if (!entity) {
            return res.status(404).json({ error: "Entity not found" });
        }

        const fileAreas = getEntityFileAreas(entity.schema || {}, entity.slug);
        const defaultAreaId = String(req.body.areaId || req.body.context || "record_details");
        const defaultArea = fileAreas.find(item => item.id === defaultAreaId || item.context === defaultAreaId) || fileAreas[0];
        const defaultMatchField = String(req.body.matchField || defaultArea.matchField || "").trim();
        const matchStrategy = String(req.body.matchStrategy || "folder");
        const matchMode = String(req.body.matchMode || "equals");

        if (!defaultMatchField && matchStrategy !== "manifest") {
            return res.status(400).json({
                error: "matchField is required unless matchStrategy is manifest. Configure it in metadata or pass it in the request."
            });
        }

        const manifestRows = parseAttachmentManifest(manifestFile);
        const manifestByPath = new Map();

        manifestRows.forEach(row => {
            const rawPaths = [
                row.relativePath,
                row.relative_path,
                row.path,
                row.file,
                row.fileName,
                row.filename,
                row.name
            ].filter(Boolean);

            rawPaths.forEach(rawPath => {
                pathLookupKeys(rawPath).forEach(key => {
                    if (!manifestByPath.has(key)) {
                        manifestByPath.set(key, row);
                    }
                });
            });
        });

        const recordResult = await pool.query(
            `select id, data
             from records
             where tenant_id = $1
             and archive_id = $2
             and entity_id = $3
             and deleted_at is null`,
            [tenant.id, archive.id, entity.id]
        );

        const normalizeMatch = value => String(value || "")
            .trim()
            .toLowerCase()
            .replace(/\.[^.]+$/, "")
            .replace(/[^a-z0-9]+/g, "");

        function findArea(areaId) {
            return fileAreas.find(item => item.id === areaId || item.context === areaId) || defaultArea;
        }

        function getUploadedRelativePath(uploaded, index) {
            return getIndexedBodyValue(req.body.fileRelativePaths, index) || uploaded.originalname || "";
        }

        function getManifestRow(uploaded, index) {
            const relativePath = getUploadedRelativePath(uploaded, index);

            for (const key of pathLookupKeys(relativePath)) {
                const row = manifestByPath.get(key);
                if (row) return row;
            }

            return null;
        }

        function getManifestDocumentId(row) {
            return row?.documentId ||
                row?.document_id ||
                row?.DocumentId ||
                row?.DOCUMENTID ||
                row?.id ||
                "";
        }

        function getFolderMatchValue(uploaded, index) {
            const normalized = normalizePathKey(getUploadedRelativePath(uploaded, index));
            const parts = normalized.split("/").filter(Boolean);
            if (parts.length < 2) return "";
            return parts[parts.length - 2];
        }

        function resolveMatch(uploaded, index) {
            const manifestRow = getManifestRow(uploaded, index);

            if (manifestRow) {
                const area = findArea(manifestRow.areaId || manifestRow.area_id || manifestRow.context || defaultAreaId);
                const matchField = String(manifestRow.matchField || manifestRow.match_field || defaultMatchField || "").trim();
                const matchValue = manifestRow.matchValue || manifestRow.match_value || manifestRow.recordId || manifestRow.record_id || manifestRow.id;

                return {
                    area,
                    matchField,
                    matchValue,
                    manifestRow,
                    source: "manifest"
                };
            }

            if (matchStrategy === "manifest") {
                return { area: defaultArea, matchField: defaultMatchField, matchValue: "", source: "manifest-missing" };
            }

            if (matchStrategy === "folder") {
                return {
                    area: defaultArea,
                    matchField: defaultMatchField,
                    matchValue: getFolderMatchValue(uploaded, index),
                    source: "folder"
                };
            }

            return {
                area: defaultArea,
                matchField: defaultMatchField,
                matchValue: path.basename(uploaded.originalname || ""),
                source: "filename"
            };
        }

        const client = await pool.connect();
        const results = [];

        try {
            await client.query("begin");

            let documentsEntity = null;
            let documentsRecords = [];

            const existingDocumentsResult = await client.query(
                `select * from entities
                 where tenant_id = $1
                 and archive_id = $2
                 and slug = $3`,
                [tenant.id, archive.id, "documents"]
            );

            if (existingDocumentsResult.rows[0]) {
                documentsEntity = existingDocumentsResult.rows[0];

                const existingDocumentRecords = await client.query(
                    `select id, data
                     from records
                     where tenant_id = $1
                     and archive_id = $2
                     and entity_id = $3
                     and deleted_at is null`,
                    [tenant.id, archive.id, documentsEntity.id]
                );

                documentsRecords = existingDocumentRecords.rows;
            }

            function normalizeExact(value) {
                return String(value || "").trim().toLowerCase();
            }

            function samePath(left, right) {
                const leftKeys = new Set(pathLookupKeys(left));
                return pathLookupKeys(right).some(key => leftKeys.has(key));
            }

            function findExistingDocumentRecord({ manifestRow, matchField, matchedValue, relativePath, originalName }) {
                if (!documentsEntity || documentsRecords.length === 0) {
                    return null;
                }

                const manifestDocumentId = getManifestDocumentId(manifestRow);

                if (manifestDocumentId) {
                    const byDocumentId = documentsRecords.find(row =>
                        normalizeExact(row.data?.DocumentId) === normalizeExact(manifestDocumentId) ||
                        normalizeExact(row.data?.documentId) === normalizeExact(manifestDocumentId) ||
                        normalizeExact(row.data?.document_id) === normalizeExact(manifestDocumentId)
                    );

                    if (byDocumentId) {
                        return byDocumentId;
                    }
                }

                if (relativePath) {
                    const byRelativePath = documentsRecords.find(row =>
                        samePath(row.data?.RelativePath || row.data?.relativePath || row.data?.relative_path || row.data?.Path || row.data?.path, relativePath)
                    );

                    if (byRelativePath) {
                        return byRelativePath;
                    }
                }

                if (matchField && matchedValue) {
                    const candidates = documentsRecords.filter(row =>
                        normalizeMatch(row.data?.[matchField]) === normalizeMatch(matchedValue)
                    );

                    if (candidates.length === 1) {
                        return candidates[0];
                    }

                    if (originalName) {
                        const byName = candidates.find(row =>
                            normalizeExact(row.data?.FileName || row.data?.fileName || row.data?.filename) === normalizeExact(originalName)
                        );

                        if (byName) {
                            return byName;
                        }
                    }
                }

                return null;
            }

            function mergeDocumentData(existingData, file, uploaded, matchField, matchedValue, relativePath, originalName) {
                return {
                    ...(existingData || {}),
                    File: String(file.id),
                    FileId: String(file.id),
                    FileName: existingData?.FileName || originalName,
                    MimeType: uploaded.mimetype || existingData?.MimeType || null,
                    FileSize: uploaded.size || uploaded.buffer.length,
                    UploadedAt: new Date().toISOString(),
                    RelativePath: existingData?.RelativePath || relativePath,
                    MatchField: existingData?.MatchField || matchField,
                    MatchValue: existingData?.MatchValue || matchedValue
                };
            }

            for (const [uploadedIndex, uploaded] of uploadedFiles.entries()) {
                const resolved = resolveMatch(uploaded, uploadedIndex);
                const area = resolved.area || defaultArea;
                const matchField = resolved.matchField || defaultMatchField;
                const wanted = normalizeMatch(resolved.matchValue);

                if (!matchField || !wanted) {
                    results.push({
                        fileName: uploaded.originalname,
                        status: "unmatched",
                        reason: "No match value found",
                        matchSource: resolved.source
                    });
                    continue;
                }

                const rawRelativePath = getUploadedRelativePath(uploaded, uploadedIndex);
                const originalName = path.basename(rawRelativePath || uploaded.originalname || "file");
                const relativePath = String(rawRelativePath || originalName).replace(/\\/g, "/");

                const matches = recordResult.rows.filter(row => {
                    const recordValue = normalizeMatch(row.data?.[matchField]);
                    if (!recordValue) return false;
                    if (matchMode === "contains" && resolved.source === "filename") return normalizeMatch(path.basename(uploaded.originalname)).includes(recordValue);
                    return recordValue === wanted;
                });

                // Important: when Documents already exists as its own entity, some files may belong
                // to another source entity than the one currently used in the Import Engine.
                // Example: uploading from Invoices while a manifest row points to WorkflowId.
                // In that case we still allow the upload if we can reconcile the physical file
                // directly to an existing Documents record by DocumentId or RelativePath.
                const preMatchedDocumentRecord = findExistingDocumentRecord({
                    manifestRow: resolved.manifestRow,
                    matchField,
                    matchedValue: resolved.matchValue,
                    relativePath,
                    originalName
                });

                if (matches.length !== 1 && !preMatchedDocumentRecord) {
                    results.push({
                        fileName: uploaded.originalname,
                        status: matches.length === 0 ? "unmatched" : "ambiguous",
                        matches: matches.length,
                        matchSource: resolved.source,
                        matchField,
                        matchValue: resolved.matchValue
                    });
                    continue;
                }

                const matchedRecord = matches[0] || null;
                const storageFileName = safeStorageName(originalName);
                const storageKey = path.join(tenant.slug, archive.slug, storageFileName);
                const checksum = sha256Buffer(uploaded.buffer);
                const fullPath = await ensureStorageDirectory(storageKey);
                await fsp.writeFile(fullPath, uploaded.buffer);

                try {
                    const fileResult = await client.query(
                        `insert into files
                            (tenant_id, archive_id, storage_key, original_name, mime_type, file_size, checksum_sha256, uploaded_by, metadata)
                         values ($1, $2, $3, $4, $5, $6, $7, $8, $9::jsonb)
                         returning *`,
                        [
                            tenant.id,
                            archive.id,
                            storageKey,
                            originalName,
                            uploaded.mimetype || null,
                            uploaded.size || uploaded.buffer.length,
                            checksum,
                            req.user.id,
                            JSON.stringify({
                                bulkUpload: true,
                                relativePath,
                                matchStrategy,
                                matchSource: resolved.source,
                                matchField,
                                matchValue: resolved.matchValue
                            })
                        ]
                    );

                    const file = fileResult.rows[0];

                    const matchedValue = matchedRecord?.data?.[matchField] ?? resolved.matchValue;

                    const existingDocumentRecord = preMatchedDocumentRecord || findExistingDocumentRecord({
                        manifestRow: resolved.manifestRow,
                        matchField,
                        matchedValue,
                        relativePath,
                        originalName
                    });

                    let documentRecordId = null;
                    let documentStatus = "created";

                    if (existingDocumentRecord) {
                        documentRecordId = existingDocumentRecord.id;
                        documentStatus = "updated_existing_document";

                        const mergedData = mergeDocumentData(
                            existingDocumentRecord.data,
                            file,
                            uploaded,
                            matchField,
                            matchedValue,
                            relativePath,
                            originalName
                        );

                        await client.query(
                            `update records
                             set data = $1::jsonb
                             where id = $2`,
                            [JSON.stringify(mergedData), documentRecordId]
                        );

                        existingDocumentRecord.data = mergedData;
                    } else {
                        if (!documentsEntity) {
                            documentsEntity = await ensureDocumentsEntityAndRelation(
                                client,
                                tenant.id,
                                archive.id,
                                entity,
                                matchField
                            );
                        } else if (matchField && !(documentsEntity.schema?.fields || []).some(field => field.name === matchField)) {
                            documentsEntity = await ensureDocumentsEntityAndRelation(
                                client,
                                tenant.id,
                                archive.id,
                                entity,
                                matchField
                            );
                        }

                        const documentData = {
                            DocumentId: getManifestDocumentId(resolved.manifestRow) || String(file.id),
                            File: String(file.id),
                            FileId: String(file.id),
                            FileName: originalName,
                            DocumentType: area.label || area.context || area.id || "Document",
                            SourceEntity: entity.slug,
                            SourceRecordId: matchedRecord ? String(matchedRecord.id) : "",
                            MatchField: matchField,
                            MatchValue: matchedValue,
                            MimeType: uploaded.mimetype || null,
                            FileSize: uploaded.size || uploaded.buffer.length,
                            UploadedAt: new Date().toISOString(),
                            RelativePath: relativePath
                        };

                        if (matchField) {
                            documentData[matchField] = matchedValue;
                        }

                        const documentRecordResult = await client.query(
                            `insert into records (tenant_id, archive_id, entity_id, data)
                             values ($1, $2, $3, $4::jsonb)
                             returning id, data`,
                            [
                                tenant.id,
                                archive.id,
                                documentsEntity.id,
                                JSON.stringify(documentData)
                            ]
                        );

                        documentRecordId = documentRecordResult.rows[0].id;

                        documentsRecords.push({
                            id: documentRecordId,
                            data: documentRecordResult.rows[0].data
                        });
                    }

                    const linkResult = await client.query(
                        `insert into file_links
                            (tenant_id, archive_id, file_id, target_type, target_id, entity_slug, record_id, field_name, context, relation_type, created_by)
                         values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
                         returning *`,
                        [
                            tenant.id,
                            archive.id,
                            file.id,
                            "record",
                            String(documentRecordId),
                            documentsEntity.slug,
                            documentRecordId,
                            "File",
                            "documents",
                            "document_file",
                            req.user.id
                        ]
                    );

                    results.push({
                        fileName: uploaded.originalname,
                        status: "linked",
                        fileId: file.id,
                        linkId: linkResult.rows[0].id,
                        recordId: matchedRecord?.id || null,
                        documentRecordId,
                        documentEntity: documentsEntity.slug,
                        documentStatus,
                        matchSource: resolved.source,
                        matchField,
                        matchedValue
                    });
                } catch (error) {
                    await fsp.unlink(fullPath).catch(() => {});
                    throw error;
                }
            }

            await logAudit(
                client,
                req,
                tenant.id,
                "files.bulk_upload",
                "entity",
                entity.slug,
                {
                    archive: archive.slug,
                    defaultArea: defaultArea?.id,
                    defaultMatchField,
                    matchStrategy,
                    files: results.length
                }
            );

            await client.query("commit");

            res.json({ success: true, area: defaultArea, matchField: defaultMatchField, matchStrategy, results });
        } catch (error) {
            await client.query("rollback");
            throw error;
        } finally {
            client.release();
        }
    })
);


// Compatibility route for nested JSON attachment links.
// Must stay above /api/files/:fileId/download, otherwise Express treats "by-path" as a fileId.
app.get(
    "/api/files/by-path/download",
    requireAuth,
    requireTenant,
    asyncRoute(async (req, res) => {
        const tenant = req.tenant;
        const archiveId = req.query.archiveId || req.query.archive;
        const relativePath = req.query.relativePath || req.query.path;

        if (!archiveId || !relativePath) {
            return res.status(400).json({ error: "archiveId and path/relativePath are required" });
        }

        const archive = await getArchiveBySlug(pool, tenant.id, archiveId);

        if (!archive) {
            return res.status(404).json({ error: "Archive not found" });
        }

        const wantedKeys = new Set(pathLookupKeys(relativePath));

        const result = await pool.query(
            `select * from files
             where tenant_id = $1
             and archive_id = $2
             and deleted_at is null
             order by uploaded_at desc`,
            [tenant.id, archive.id]
        );

        const file = result.rows.find(candidate => {
            const metadata = candidate.metadata || {};
            const candidateValues = [
                metadata.relativePath,
                metadata.relative_path,
                metadata.path,
                candidate.original_name,
                candidate.storage_key
            ].filter(Boolean);

            return candidateValues.some(value =>
                pathLookupKeys(value).some(key => wantedKeys.has(key))
            );
        });

        if (!file) {
            return res.status(404).json({
                error: "File not found for relative path",
                relativePath
            });
        }

        const fullPath = path.resolve(STORAGE_ROOT, file.storage_key);
        const storageRoot = path.resolve(STORAGE_ROOT);

        if (!fullPath.startsWith(storageRoot)) {
            return res.status(400).json({ error: "Invalid file path" });
        }

        if (!fs.existsSync(fullPath)) {
            return res.status(404).json({
                error: "Physical file not found",
                fileId: file.id,
                storageKey: file.storage_key
            });
        }

        res.setHeader("Content-Type", file.mime_type || "application/octet-stream");
        res.download(fullPath, file.original_name);
    })
);

app.get(
    "/api/files/download-by-path",
    requireAuth,
    requireTenant,
    asyncRoute(async (req, res) => {
        const tenant = req.tenant;
        const archiveId = req.query.archiveId;
        const relativePath = req.query.relativePath;

        if (!archiveId || !relativePath) {
            return res.status(400).json({ error: "archiveId and relativePath are required" });
        }

        const archive = await getArchiveBySlug(pool, tenant.id, archiveId);

        if (!archive) {
            return res.status(404).json({ error: "Archive not found" });
        }

        const wantedKeys = new Set(pathLookupKeys(relativePath));

        const result = await pool.query(
            `select * from files
             where tenant_id = $1
             and archive_id = $2
             and deleted_at is null
             order by uploaded_at desc`,
            [tenant.id, archive.id]
        );

        const file = result.rows.find(candidate => {
            const metadata = candidate.metadata || {};
            const candidateValues = [
                metadata.relativePath,
                metadata.relative_path,
                metadata.path,
                candidate.original_name,
                candidate.storage_key
            ].filter(Boolean);

            return candidateValues.some(value =>
                pathLookupKeys(value).some(key => wantedKeys.has(key))
            );
        });

        if (!file) {
            return res.status(404).json({
                error: "File not found for relative path",
                relativePath
            });
        }

        const fullPath = path.resolve(STORAGE_ROOT, file.storage_key);
        const storageRoot = path.resolve(STORAGE_ROOT);

        if (!fullPath.startsWith(storageRoot)) {
            return res.status(400).json({ error: "Invalid file path" });
        }

        if (!fs.existsSync(fullPath)) {
            return res.status(404).json({
                error: "Physical file not found",
                fileId: file.id,
                storageKey: file.storage_key
            });
        }

        res.setHeader("Content-Type", file.mime_type || "application/octet-stream");
        res.download(fullPath, file.original_name);
    })
);

app.get(
    "/api/files/:fileId/download",
    requireAuth,
    requireTenant,
    asyncRoute(async (req, res) => {
        const tenant = req.tenant;

        const result = await pool.query(
            `select * from files
             where tenant_id = $1
             and id = $2
             and deleted_at is null`,
            [tenant.id, req.params.fileId]
        );

        const file = result.rows[0];

        if (!file) {
            return res.status(404).json({ error: "File not found" });
        }

        const fullPath = path.resolve(STORAGE_ROOT, file.storage_key);
        const storageRoot = path.resolve(STORAGE_ROOT);

        if (!fullPath.startsWith(storageRoot)) {
            return res.status(400).json({ error: "Invalid file path" });
        }

        if (!fs.existsSync(fullPath)) {
            return res.status(404).json({
                error: "Physical file not found",
                fileId: file.id,
                storageKey: file.storage_key
            });
        }

        res.setHeader("Content-Type", file.mime_type || "application/octet-stream");
        res.download(fullPath, file.original_name);
    })
);

app.delete(
    "/api/files/links/:linkId",
    requireAuth,
    requireTenant,
    asyncRoute(async (req, res) => {
        const tenant = req.tenant;

        const result = await pool.query(
            `delete from file_links
             where tenant_id = $1
             and id = $2
             returning id`,
            [tenant.id, req.params.linkId]
        );

        if (!result.rows[0]) {
            return res.status(404).json({ error: "File link not found" });
        }

        res.json({ success: true });
    })
);

app.delete(
    "/api/files/:fileId",
    requireAuth,
    requireTenant,
    asyncRoute(async (req, res) => {
        const tenant = req.tenant;

        const result = await pool.query(
            `update files
             set deleted_at = now()
             where tenant_id = $1
             and id = $2
             and deleted_at is null
             returning id`,
            [tenant.id, req.params.fileId]
        );

        if (!result.rows[0]) {
            return res.status(404).json({ error: "File not found" });
        }

        res.json({ success: true });
    })
);

app.use((req, res) => {
    res.status(404).json({
        error: "Route not found",
        method: req.method,
        path: req.path
    });
});

app.use((error, req, res, next) => {
    console.error(error);
    res.status(500).json({ error: error.message || "Internal server error" });
});

app.listen(PORT, () => {
    console.log(`PostgreSQL backend running on http://localhost:${PORT}`);
});

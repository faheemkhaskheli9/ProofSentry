-- Quota counts submissions, so deleting an assessment never refunds one.
ALTER TABLE guest_principals ADD COLUMN submissions integer NOT NULL DEFAULT 0;
UPDATE guest_principals g SET submissions =
    (SELECT count(*) FROM assessments a WHERE a.owner_id = g.id);

ALTER TABLE assessments
    ADD COLUMN parent_id uuid REFERENCES assessments ON DELETE CASCADE,
    ADD COLUMN root_id uuid,
    ADD COLUMN input_type text NOT NULL DEFAULT 'text',
    ADD COLUMN country text,
    ADD COLUMN locale text NOT NULL DEFAULT 'en',
    ADD COLUMN language text,
    ADD COLUMN concern text,
    ADD COLUMN generation integer NOT NULL DEFAULT 1,
    ADD COLUMN policy_version text,
    ADD COLUMN generated_at timestamptz,
    ADD COLUMN expires_at timestamptz,
    ADD COLUMN deadline_at timestamptz NOT NULL DEFAULT (now() + interval '30 seconds'),
    ADD COLUMN deleted_at timestamptz;
UPDATE assessments a SET root_id = a.id, expires_at = g.expires_at,
    input_type = COALESCE((SELECT j.detector_key FROM jobs j WHERE j.assessment_id = a.id LIMIT 1), 'text')
    FROM guest_principals g WHERE g.id = a.owner_id;
ALTER TABLE assessments
    ALTER COLUMN expires_at SET NOT NULL,
    ALTER COLUMN root_id SET NOT NULL,
    ADD CONSTRAINT assessments_status CHECK (status IN
        ('queued','running','completed','partial','failed','canceled','deleting','deleted')),
    ADD CONSTRAINT assessments_concern CHECK (concern IN ('high','elevated','limited','inconclusive')),
    ADD CONSTRAINT assessments_input_type CHECK (input_type IN ('text','url','image'));
CREATE INDEX assessments_expiry ON assessments (expires_at);
CREATE INDEX assessments_root ON assessments (root_id);
CREATE INDEX assessments_active ON assessments (deadline_at) WHERE status IN ('queued','running');

ALTER TABLE assessment_inputs
    ALTER COLUMN content DROP NOT NULL,
    ADD COLUMN object_key text UNIQUE,
    ADD COLUMN expires_at timestamptz NOT NULL DEFAULT (now() + interval '1 hour'),
    ADD CONSTRAINT assessment_inputs_source CHECK (num_nonnulls(content, object_key) = 1);

-- OCR text and QR payloads live only for the short correction window.
CREATE TABLE extracted_content (
    assessment_id uuid PRIMARY KEY REFERENCES assessments ON DELETE CASCADE,
    text text NOT NULL,
    qr jsonb NOT NULL DEFAULT '[]',
    expires_at timestamptz NOT NULL
);
CREATE INDEX extracted_content_expiry ON extracted_content (expires_at);

ALTER TABLE jobs
    ADD COLUMN lease_token uuid,
    ADD COLUMN lease_until timestamptz,
    ADD COLUMN attempts integer NOT NULL DEFAULT 0,
    ADD COLUMN deadline_at timestamptz NOT NULL DEFAULT (now() + interval '30 seconds'),
    ADD COLUMN error_code text,
    ADD CONSTRAINT jobs_state CHECK (state IN ('queued','running','succeeded','failed','canceled'));
CREATE INDEX jobs_active ON jobs (deadline_at) WHERE state IN ('queued','running');

CREATE TABLE check_results (
    assessment_id uuid NOT NULL REFERENCES assessments ON DELETE CASCADE,
    check_key text NOT NULL,
    state text NOT NULL CHECK (state IN ('completed','unavailable','unsupported','skipped','failed')),
    mandatory boolean NOT NULL,
    reason text,
    detector_version text NOT NULL,
    observed_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (assessment_id, check_key)
);

CREATE TABLE findings (
    assessment_id uuid NOT NULL REFERENCES assessments ON DELETE CASCADE,
    position integer NOT NULL,
    code text NOT NULL,
    severity text NOT NULL CHECK (severity IN ('high','medium','low','info')),
    evidence_kind text NOT NULL CHECK (evidence_kind IN
        ('observed_fact','external_report','heuristic','model_inference')),
    redacted_excerpt text NOT NULL CHECK (char_length(redacted_excerpt) <= 200),
    span int4range,
    source_ref text NOT NULL,
    observed_at timestamptz NOT NULL DEFAULT now(),
    detector_version text NOT NULL,
    limitations text NOT NULL,
    PRIMARY KEY (assessment_id, position)
);

CREATE TABLE assessment_actions (
    assessment_id uuid NOT NULL REFERENCES assessments ON DELETE CASCADE,
    position integer NOT NULL,
    action_code text NOT NULL,
    PRIMARY KEY (assessment_id, position)
);

-- Processing and evidence reuse are separate, append-only decisions.
CREATE TABLE consent_events (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    assessment_id uuid NOT NULL REFERENCES assessments ON DELETE CASCADE,
    purpose text NOT NULL CHECK (purpose IN ('processing','evidence_reuse')),
    granted boolean NOT NULL,
    policy_version text NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX consent_events_assessment ON consent_events (assessment_id);

CREATE TABLE feedback (
    assessment_id uuid PRIMARY KEY REFERENCES assessments ON DELETE CASCADE,
    rating text NOT NULL CHECK (rating IN ('helpful','unclear','false_alarm','missed_risk')),
    revisions integer NOT NULL DEFAULT 1,
    updated_at timestamptz NOT NULL DEFAULT now()
);

-- Content-free and without foreign keys: it must outlive the rows it removes.
CREATE TABLE deletion_ledger (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    root_id uuid NOT NULL UNIQUE,
    owner_id uuid NOT NULL,
    subject_ids uuid[] NOT NULL,
    state text NOT NULL DEFAULT 'requested' CHECK (state IN ('requested','completed')),
    requested_at timestamptz NOT NULL DEFAULT now(),
    completed_at timestamptz,
    replay_until timestamptz NOT NULL DEFAULT (now() + interval '31 days')
);
CREATE INDEX deletion_ledger_pending ON deletion_ledger (requested_at) WHERE state = 'requested';
CREATE INDEX deletion_ledger_subjects ON deletion_ledger USING gin (subject_ids);

CREATE TABLE audit_events (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    event text NOT NULL,
    subject_id uuid,
    occurred_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX audit_events_age ON audit_events (occurred_at);

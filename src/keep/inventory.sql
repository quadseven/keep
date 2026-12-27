-- One row per poll. An empty successful batch is [], a failed batch is NULL.
CREATE TABLE IF NOT EXISTS source_attempt (
    source text NOT NULL,
    started_at timestamptz NOT NULL,
    state text NOT NULL,
    reason text,
    observations jsonb,
    PRIMARY KEY (source, started_at),
    CHECK (
        (state = 'ok' AND reason IS NULL AND observations IS NOT NULL
            AND jsonb_typeof(observations) = 'array')
        OR (state IN ('failed', 'not configured') AND reason IS NOT NULL
            AND observations IS NULL)
    )
);

CREATE INDEX IF NOT EXISTS source_success ON source_attempt (source, started_at DESC)
    WHERE state = 'ok';
CREATE INDEX IF NOT EXISTS recent_failure ON source_attempt (started_at DESC)
    WHERE state = 'failed';

-- The last successful row carries forward open clocks even after earlier polls expire.
ALTER TABLE source_attempt ADD COLUMN IF NOT EXISTS episodes jsonb;

-- One rolling interval for the entire scheduled inventory. Never reset its fence.
CREATE TABLE IF NOT EXISTS inventory_publisher (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    generation bigint NOT NULL,
    started_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    cleaned_on date,
    published boolean NOT NULL DEFAULT false
);

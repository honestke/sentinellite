CREATE TABLE IF NOT EXISTS events
(
    time      DateTime64(3, 'UTC') CODEC(Delta, ZSTD),
    received  DateTime64(3, 'UTC') CODEC(Delta, ZSTD),
    source    LowCardinality(String),
    host      LowCardinality(String),
    app       LowCardinality(String),
    severity  UInt8,
    kind      LowCardinality(String),
    message   String CODEC(ZSTD(3)),
    fields    Map(LowCardinality(String), String) CODEC(ZSTD(3)),
    INDEX idx_src_ip fields['src_ip'] TYPE bloom_filter(0.01) GRANULARITY 4,
    INDEX idx_user fields['user'] TYPE bloom_filter(0.01) GRANULARITY 4,
    INDEX idx_message message TYPE tokenbf_v1(32768, 3, 0) GRANULARITY 4
)
ENGINE = MergeTree
PARTITION BY toYYYYMMDD(time)
ORDER BY (source, app, kind, time)
TTL toDateTime(time) + INTERVAL {retention_days} DAY DELETE;

CREATE TABLE IF NOT EXISTS alerts
(
    id         String,
    rule_id    LowCardinality(String),
    title      String,
    severity   LowCardinality(String),
    group_key  String,
    count      UInt32,
    first_seen DateTime64(3, 'UTC'),
    last_seen  DateTime64(3, 'UTC'),
    fired      DateTime64(3, 'UTC'),
    hosts      Array(String),
    samples    Array(String),
    mitre      Array(String)
)
ENGINE = ReplacingMergeTree
ORDER BY (id)
TTL toDateTime(fired) + INTERVAL 400 DAY DELETE;

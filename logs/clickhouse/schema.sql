CREATE DATABASE IF NOT EXISTS gk;
CREATE TABLE IF NOT EXISTS gk.events
(
    t DateTime64(3, 'UTC') CODEC(Delta, ZSTD(1)),
    id String CODEC(ZSTD(1)),
    mod LowCardinality(String),
    sub LowCardinality(String),
    src String CODEC(ZSTD(1)),
    dst String CODEC(ZSTD(1)),
    sport UInt16,
    dport UInt16,
    proto LowCardinality(String),
    `in` LowCardinality(String),
    `out` LowCardinality(String),
    rule LowCardinality(String),
    text String CODEC(ZSTD(3)),
    user LowCardinality(String),
    bytes UInt64 CODEC(ZSTD(1)),
    severity LowCardinality(String),
    via LowCardinality(String),
    INDEX i_mod mod TYPE set(8) GRANULARITY 1,
    INDEX i_src src TYPE bloom_filter(0.01) GRANULARITY 2,
    INDEX i_dst dst TYPE bloom_filter(0.01) GRANULARITY 2
)
ENGINE = ReplacingMergeTree
PARTITION BY toYYYYMMDD(t)
ORDER BY (t, id);

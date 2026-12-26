CREATE TABLE IF NOT EXISTS gk.flows
(
    t DateTime64(3, 'UTC') CODEC(Delta, ZSTD(1)),
    src String CODEC(ZSTD(1)), dst String CODEC(ZSTD(1)), sport UInt16, dport UInt16, proto LowCardinality(String),
    packets UInt64 CODEC(ZSTD(1)), bytes UInt64 CODEC(ZSTD(1)),
    nsrc String CODEC(ZSTD(1)), ndst String CODEC(ZSTD(1)), nsport UInt16, ndport UInt16,
    exporter LowCardinality(String),
    INDEX i_src src TYPE bloom_filter(0.01) GRANULARITY 2,
    INDEX i_dst dst TYPE bloom_filter(0.01) GRANULARITY 2
)
ENGINE = MergeTree
PARTITION BY toYYYYMMDD(t)
ORDER BY t;

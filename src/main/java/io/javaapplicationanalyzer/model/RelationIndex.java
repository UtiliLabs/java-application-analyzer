package io.javaapplicationanalyzer.model;

import java.util.*;

/** 다대다 관계를 양방향으로 조회한다. 관계 해석 자체는 분석기 책임이다. */
public final class RelationIndex {
    /** 출발·도착 ID와 관계 종류, 근거 및 신뢰도를 보유하는 불변 간선. */
    public static final class Edge {
        public final String from, to, kind, evidenceId;
        public final Confidence confidence;
        /** 근거가 없는 빈 관계를 허용하지 않는다. */
        public Edge(String from, String to, String kind, String evidenceId, Confidence confidence) {
            this.from = Objects.requireNonNull(from); this.to = Objects.requireNonNull(to);
            this.kind = Objects.requireNonNull(kind); this.evidenceId = Objects.requireNonNull(evidenceId);
            this.confidence = Objects.requireNonNull(confidence);
            if (from.isEmpty() || to.isEmpty() || evidenceId.isEmpty() || kind.isEmpty()) throw new IllegalArgumentException("empty edge");
        }
    }
    private final Map<String,List<Edge>> outgoing, incoming;
    /** 정렬·중복 제거 후 정방향/역방향 인덱스를 동시에 생성한다. */
    public RelationIndex(Collection<Edge> edges) {
        Map<String,List<Edge>> out = new TreeMap<>(), in = new TreeMap<>();
        Set<String> keys = new HashSet<>();
        List<Edge> ordered = new ArrayList<>(edges);
        ordered.sort(Comparator.comparing((Edge e) -> e.from).thenComparing(e -> e.to).thenComparing(e -> e.kind).thenComparing(e -> e.evidenceId).thenComparing(e -> e.confidence.name()));
        // 동일 근거와 신뢰 상태인 간선만 중복으로 간주한다.
        for (Edge e : ordered) {
            if (!keys.add(StableId.of("EDGE", e.from,e.to,e.kind,e.evidenceId,e.confidence.name()))) continue;
            out.computeIfAbsent(e.from, k -> new ArrayList<>()).add(e);
            in.computeIfAbsent(e.to, k -> new ArrayList<>()).add(e);
        }
        outgoing = freeze(out); incoming = freeze(in);
    }
    /** 내부 리스트와 맵 모두 읽기 전용으로 전환한다. */
    private static Map<String,List<Edge>> freeze(Map<String,List<Edge>> map) {
        map.replaceAll((k,v) -> Collections.unmodifiableList(v)); return Collections.unmodifiableMap(map);
    }
    /** 해당 ID에서 출발하는 직접 관계를 반환한다. 없으면 빈 목록. */
    public List<Edge> outgoing(String id) { return outgoing.getOrDefault(id, Collections.emptyList()); }
    /** 해당 ID에 도달하는 직접 관계를 반환한다. 없으면 빈 목록. */
    public List<Edge> incoming(String id) { return incoming.getOrDefault(id, Collections.emptyList()); }
}

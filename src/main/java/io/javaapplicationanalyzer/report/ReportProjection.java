package io.javaapplicationanalyzer.report;

import java.util.*;

/** 상세 레코드를 API/비API 범위별 마스터 셀로 변환하는 공통 기반이다. 분석 결과를 추정하지 않는다. */
public final class ReportProjection {
    /** 인스턴스가 필요 없는 투영 도구이다. */
    private ReportProjection() { }

    /** 상세 필드의 이름·값과 정본에 정의된 마스터 목적 키를 보존한다. */
    public static final class Field {
        public final String name, value;
        public final List<String> targets;
        /** 하나의 필드가 여러 마스터 영역에 필요한 경우 목적 키를 명시적으로 지정한다. */
        public Field(String name, String value, String... targets) {
            this.name = Objects.requireNonNull(name);
            this.value = Objects.requireNonNull(value);
            if (name.isEmpty() || targets.length == 0) throw new IllegalArgumentException("필드 이름/목적지 누락");
            LinkedHashSet<String> set = new LinkedHashSet<>(Arrays.asList(targets));
            if (set.contains(null) || set.contains("") || set.size() != targets.length) throw new IllegalArgumentException("목적지 오류");
            this.targets = Collections.unmodifiableList(new ArrayList<>(set));
        }
    }

    /** API 또는 비API/전역 레코드의 관계를 명시적으로 저장한다. */
    public static final class Record {
        public final String scopeId, recordId, sheet;
        public final List<Field> fields;
        /** 범위와 고유 레코드 ID를 분리하며 동일 범위 내 레코드의 중복을 금지한다. */
        public Record(String scopeId, String recordId, String sheet, List<Field> fields) {
            this.scopeId = nonEmpty(scopeId);
            this.recordId = nonEmpty(recordId);
            this.sheet = nonEmpty(sheet);
            if (fields.isEmpty()) throw new IllegalArgumentException("빈 레코드");
            this.fields = Collections.unmodifiableList(new ArrayList<>(fields));
            Set<String> names = new HashSet<>();
            for (Field field : this.fields) if (!names.add(field.name)) throw new IllegalArgumentException("중복 필드");
        }
    }

    /** 식별자에 빈 문자열을 허용하지 않는다. */
    private static String nonEmpty(String value) {
        if (Objects.requireNonNull(value).trim().isEmpty()) throw new IllegalArgumentException("빈 식별자");
        return value;
    }

    /**
     * 공통 레코드를 마스터의 고정 컬럼 키에 투영한다. 필드 누락/잘못된 목적지/중복은 오류로 처리한다.
     * @param records 정규화 및 마스킹이 완료된 공통 상세 레코드
     * @param allowedKeys 정본의 마스터 컬럼 키
     * @return 범위 → 컬럼 키 → 개별 항목 목록(불변)
     */
    public static Map<String,Map<String,List<Entry>>> project(Collection<Record> records, Collection<String> allowedKeys) {
        Set<String> keys = new HashSet<>(allowedKeys);
        Map<String,Map<String,List<Entry>>> output = new TreeMap<>();
        Map<String,Set<String>> seen = new HashMap<>();
        for (Record record : records) {
            Set<String> ids = seen.computeIfAbsent(record.scopeId, k -> new HashSet<>());
            if (!ids.add(record.recordId)) throw new IllegalArgumentException("범위 내 중복 레코드: " + record.recordId);
            Map<String,List<Entry>> columns = output.computeIfAbsent(record.scopeId, k -> new LinkedHashMap<>());
            for (Field field : record.fields) {
                // 목적지가 잘못된 경우 조용히 건너뛰지 않는다.
                for (String target : field.targets) {
                    if (!keys.contains(target)) throw new IllegalArgumentException("미정의 마스터 키: " + target);
                    columns.computeIfAbsent(target, k -> new ArrayList<>()).add(new Entry(record.sheet, record.recordId, field.name, field.value));
                }
            }
        }
        Map<String,Map<String,List<Entry>>> frozen = new LinkedHashMap<>();
        for (Map.Entry<String,Map<String,List<Entry>>> scope : output.entrySet()) {
            Map<String,List<Entry>> cols = new LinkedHashMap<>();
            for (Map.Entry<String,List<Entry>> column : scope.getValue().entrySet()) cols.put(column.getKey(), Collections.unmodifiableList(column.getValue()));
            frozen.put(scope.getKey(), Collections.unmodifiableMap(cols));
        }
        return Collections.unmodifiableMap(frozen);
    }

    /** 한 셀에 들어갈 상세 항목으로, 데이터 값과 출처를 합치지 않고 각각 유지한다. */
    public static final class Entry {
        public final String sheet, recordId, field, value;
        /** 상세 시트의 원래 레코드를 식별할 수 있게 한다. */
        private Entry(String sheet, String recordId, String field, String value) {
            this.sheet = sheet; this.recordId = recordId; this.field = field; this.value = value;
        }
        /** 가독성을 위한 표시 문자열. 원본의 구조적 비교에는 이 문자열 대신 필드를 사용한다. */
        public String display() { return "[" + recordId + "] " + field + " = " + value; }
    }
}

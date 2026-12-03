package io.javaapplicationanalyzer.model;

import java.util.Objects;

/** 탐지 시점의 불변 사실. 화면 문구와 정책 적용 결과는 이 사실을 변경하지 않는다. */
public final class FindingFact {
    public final String id, rule, severity, evidence, sqlId;
    public final boolean confirmed;
    public final FindingScope scope;

    /** 원본 위험도 및 선언 범위는 탐지기에서 한 번만 결정한다. */
    public FindingFact(String id,String rule,String severity,String evidence,boolean confirmed,FindingScope scope){
        this(id,rule,severity,evidence,confirmed,scope,"");
    }
    /** SQL 호출 경로의 이슈는 원본 SQL 식별자도 불변 근거에 포함한다. */
    public FindingFact(String id,String rule,String severity,String evidence,boolean confirmed,FindingScope scope,String sqlId){
        this.sqlId=Objects.requireNonNull(sqlId);
        if(!sqlId.isEmpty()&&!sqlId.matches("SQL-[0-9a-f]{64}"))throw new IllegalArgumentException("SQL 범위 식별 오류");
        this.id=Objects.requireNonNull(id);this.rule=Objects.requireNonNull(rule);
        this.severity=Objects.requireNonNull(severity);this.evidence=Objects.requireNonNull(evidence);
        this.confirmed=confirmed;this.scope=Objects.requireNonNull(scope);
        if(!id.matches("SEC-[0-9a-f]{64}")||rule.isEmpty()||severity.isEmpty())throw new IllegalArgumentException("보안 이슈 식별 오류");
    }
}

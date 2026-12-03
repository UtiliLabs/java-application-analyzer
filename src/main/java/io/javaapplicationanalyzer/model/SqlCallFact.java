package io.javaapplicationanalyzer.model;

/** 공통 실행에서 평가된 SQL 사용 지점. 실제 DB 접속·실행 성공을 뜻하지 않는다. */
public final class SqlCallFact {
    public enum Phase { PREPARE, BIND, CONSUME }

    public final String id,sqlId,evidence,condition;
    public final Phase phase;
    public final int position;

    public SqlCallFact(String sqlId,Phase phase,String site,String evidence,String condition,int position){
        this.sqlId=sqlId;
        this.phase=phase;
        this.evidence=evidence;
        this.condition=condition;
        this.position=position;
        id=StableId.of("SQL_CALL",sqlId,phase.name(),site,condition,Integer.toString(position));
    }
}

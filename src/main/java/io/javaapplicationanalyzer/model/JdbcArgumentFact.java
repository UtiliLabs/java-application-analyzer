package io.javaapplicationanalyzer.model;

import java.util.Objects;

/** 한 호출 지점에서 확정된 스칼라 인자 원천. SQL 파싱 결과와 별도로 수집하고 정확한 SQL ID로 연결한다. */
public final class JdbcArgumentFact {
    public final String sqlId, path, type, protection, condition, evidence;
    public final String fieldId;
    public final int position, argumentCount, depth;
    public final boolean personalPlaintext;
    public JdbcArgumentFact(String sqlId, String path, String type, String protection, String condition,
                            String evidence, int position, int argumentCount, int depth) {
        this(sqlId,path,type,protection,condition,evidence,position,argumentCount,depth,false);
    }
    public JdbcArgumentFact(String sqlId, String path, String type, String protection, String condition,
                            String evidence, int position, int argumentCount, int depth,boolean personalPlaintext) {
        this(sqlId,path,type,protection,condition,evidence,position,argumentCount,depth,personalPlaintext,"");
    }
    public JdbcArgumentFact(String sqlId, String path, String type, String protection, String condition,
                            String evidence, int position, int argumentCount, int depth,boolean personalPlaintext,String fieldId) {
        if(position<1||position>argumentCount)throw new IllegalArgumentException("JDBC argument position");
        this.sqlId=Objects.requireNonNull(sqlId);this.path=Objects.requireNonNull(path);this.type=Objects.requireNonNull(type);
        this.protection=Objects.requireNonNull(protection);this.condition=Objects.requireNonNull(condition);this.evidence=Objects.requireNonNull(evidence);
        this.position=position;this.argumentCount=argumentCount;this.depth=depth;
        this.personalPlaintext=personalPlaintext;
        this.fieldId=Objects.requireNonNull(fieldId);
    }
}

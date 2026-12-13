package io.javaapplicationanalyzer.model;

import java.util.*;

/** 값이 제거된 정적 SQL 형태의 불변 의미 모델. DB 실행 여부나 실제 영향 행을 보증하지 않는다. */
public final class SqlFact {
    public enum Language { SQL, JPQL }
    public enum Operation { SELECT, INSERT, UPDATE, DELETE, MERGE }
    public enum Crud { C, R, U, D }
    public enum Role {
        PROJECTION("조회",false), COUNT("조회 COUNT",false), SUM("조회 SUM",false), MIN("조회 MIN",false), MAX("조회 MAX",false), AVG("조회 AVG",false),
        PREDICATE("조건",false), WHERE("WHERE 조건",false), JOIN("JOIN 조건",false), MERGE_ON("MERGE ON 조건",false),
        GROUP("GROUP BY",false), ORDER("ORDER BY",false), INSERT("등록",true), UPDATE("수정",true), DELETE_CONDITION("삭제 조건",false),
        UPDATE_SOURCE("수정 원천",false), MERGE_INSERT_SOURCE("MERGE 등록 원천",false), MERGE_UPDATE_SOURCE("MERGE 수정 원천",false);
        public final String label;public final boolean writesValue;
        Role(String label,boolean writesValue){this.label=label;this.writesValue=writesValue;}
        public static Role fromLabel(String label){for(Role r:values())if(r.label.equals(label))return r;throw new IllegalArgumentException("SQL 역할 불일치");}
        public boolean condition(){return this==PREDICATE||this==WHERE||this==JOIN||this==MERGE_ON||this==DELETE_CONDITION;}
    }
    public enum SourceKind { NONE, NAMED_BINDING, POSITIONAL_BINDING, LITERAL, COLUMN }
    public static final class TableUse {
        public final String table; public final Crud crud;
        public TableUse(String table,Crud crud){this.table=Objects.requireNonNull(table);this.crud=Objects.requireNonNull(crud);}
    }
    /** 매퍼 리소스와 명시 환경 선언의 연관 후보. 실제 연결은 실행 설정에 따라 달라진다. */
    public static final class DataSource {
        public final String id,name,evidence;
        public final boolean configuredDefault;
        public DataSource(String id,String name,String evidence,boolean configuredDefault){
            this.id=Objects.requireNonNull(id);this.name=Objects.requireNonNull(name);this.evidence=Objects.requireNonNull(evidence);
            this.configuredDefault=configuredDefault;
        }
    }
    public static final class ColumnUse {
        public final String column; public final Role role; public final SourceKind sourceKind;
        /** 값은 저장하지 않는다. source는 안전한 바인딩 이름/컬럼 또는 값 종류 표지다. */
        public final String source; public final String condition;
        /** JDBC 물음표의 원문 순번(1부터); 이름 바인딩/기타 값은 0. */
        public final int position;
        public ColumnUse(String column,Role role,SourceKind sourceKind,String source,String condition){this(column,role,sourceKind,source,condition,0);}
        public ColumnUse(String column,Role role,SourceKind sourceKind,String source,String condition,int position){if(position<0||position>0&&sourceKind!=SourceKind.POSITIONAL_BINDING)throw new IllegalArgumentException("SQL binding position");this.position=position;this.column=Objects.requireNonNull(column);this.role=Objects.requireNonNull(role);this.sourceKind=Objects.requireNonNull(sourceKind);this.source=Objects.requireNonNull(source);this.condition=Objects.requireNonNull(condition);}
    }
    public final Language language;
    public final Operation operation;
    public final boolean where;
    public final String safeStatement,condition;
    /** 단일 테이블의 비한정 SELECT * 문장에서 확인한 DDL 대조 대상. */
    public final String simpleStarTable;
    /** DDL에서 해석된 조회 후보와 근거. 실제 DB의 검증된 조회 컬럼과 구별한다. */
    public final List<String> ddlStarColumns;
    public final String ddlStarEvidence;
    public final Confidence confidence;
    public final List<TableUse> tables;
    public final List<ColumnUse> columns;
    /** 구문 전체에서 독립적으로 확인한 위치 파라미터 수. -1은 미확정이다. */
    public final int positionalCount;
    public final List<DataSource> dataSources;
    public final List<String> diagnostics;
    public SqlFact(Operation operation,boolean where,String safeStatement,String condition,Collection<TableUse> tables,Collection<ColumnUse> columns,Collection<String> diagnostics){
        this(Language.SQL,operation,where,safeStatement,condition,tables,columns,diagnostics);
    }
    public SqlFact(Language language,Operation operation,boolean where,String safeStatement,String condition,Collection<TableUse> tables,Collection<ColumnUse> columns,Collection<String> diagnostics){
        this(language,operation,where,safeStatement,condition,tables,columns,diagnostics,"");
    }
    public SqlFact(Language language,Operation operation,boolean where,String safeStatement,String condition,Collection<TableUse> tables,Collection<ColumnUse> columns,Collection<String> diagnostics,String simpleStarTable){
        this(language,operation,where,safeStatement,condition,tables,columns,diagnostics,simpleStarTable,-1);
    }
    public SqlFact(Language language,Operation operation,boolean where,String safeStatement,String condition,Collection<TableUse> tables,Collection<ColumnUse> columns,Collection<String> diagnostics,String simpleStarTable,int positionalCount){
        this(language,operation,where,safeStatement,condition,tables,columns,diagnostics,simpleStarTable,Collections.emptyList(),positionalCount,Collections.emptyList(),"");
    }
    private SqlFact(Language language,Operation operation,boolean where,String safeStatement,String condition,Collection<TableUse> tables,Collection<ColumnUse> columns,Collection<String> diagnostics,String simpleStarTable,Collection<DataSource> dataSources,int positionalCount,Collection<String> ddlStarColumns,String ddlStarEvidence){
        this.language=Objects.requireNonNull(language);this.operation=Objects.requireNonNull(operation);this.where=where;this.safeStatement=Objects.requireNonNull(safeStatement);this.condition=Objects.requireNonNull(condition);
        this.simpleStarTable=Objects.requireNonNull(simpleStarTable);
        this.tables=Collections.unmodifiableList(new ArrayList<>(tables));this.columns=Collections.unmodifiableList(new ArrayList<>(columns));this.diagnostics=Collections.unmodifiableList(new ArrayList<>(diagnostics));
        this.dataSources=Collections.unmodifiableList(new ArrayList<>(dataSources));
        this.positionalCount=positionalCount;
        this.ddlStarColumns=FrozenValues.list(ddlStarColumns);
        this.ddlStarEvidence=ddlStarEvidence;
        confidence=this.diagnostics.isEmpty()?(language==Language.SQL?Confidence.CONFIRMED:Confidence.INFERRED):Confidence.PARTIAL;
    }
    /** 동적 SQL 후보는 구조가 같아도 실행 조건이 다르므로 별도 형태로 유지한다. */
    public SqlFact withCondition(String condition){return new SqlFact(language,operation,where,safeStatement,condition,tables,columns,diagnostics,simpleStarTable,dataSources,positionalCount,ddlStarColumns,ddlStarEvidence);}

    public SqlFact withDataSources(Collection<DataSource> dataSources){
        return new SqlFact(language,operation,where,safeStatement,condition,tables,columns,diagnostics,simpleStarTable,dataSources,positionalCount,ddlStarColumns,ddlStarEvidence);
    }

    public SqlFact withDdlStar(Collection<String> candidates,String evidence){
        return new SqlFact(language,operation,where,safeStatement,condition,tables,columns,diagnostics,simpleStarTable,dataSources,positionalCount,candidates,evidence);
    }
}

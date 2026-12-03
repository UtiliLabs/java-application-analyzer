package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.model.SqlFact;


/** 구조화된 SQL 사실을 기존 86열 호환 표현으로 변환한다. 의미 판단은 파서/연결기에서 수행한다. */
final class SqlFactProjection {
    static void apply(SemanticEntry row,SqlFact fact){
        row.sqlFacts.add(fact);
        String prefix=fact.condition;
        tables(row,fact);
        for(SqlFact.ColumnUse c:fact.columns){
            String key=c.role.writesValue||c.role==SqlFact.Role.DELETE_CONDITION?"DB_WRITE":"DB_READ";
            add(row,key,prefix+c.column+" / "+c.role.label+(c.role.writesValue?" / 보호 미확인"+(c.condition.isEmpty()?"":" / MERGE 분기 후보"):""));
            if(c.sourceKind!=SqlFact.SourceKind.NONE)add(row,"DB_MAPPING",prefix+c.column+" ← "+c.source+(c.position>0?" / 위치 #"+c.position:""));
            if(c.sourceKind==SqlFact.SourceKind.NAMED_BINDING)SqlSourceAnalyzer.binding(row,c.column,c.source,c.role.label,prefix+c.condition);
        }
        add(row,"SQL",prefix+fact.safeStatement);
        for(String d:fact.diagnostics)add(row,"DIAGNOSTICS",prefix+d);
    }
    /** 명시 환경을 연결한 뒤 기존 테이블 컬럼을 동일한 의미 사실에서 다시 투영한다. */
    static void scopedTables(SemanticEntry row){
        row.remove("DB_TABLES");
        for(SqlFact fact:row.sqlFacts)tables(row,fact);
    }

    private static void tables(SemanticEntry row,SqlFact fact){
        for(SqlFact.TableUse table:fact.tables){
            String label=tableLabel(fact,table);
            if(fact.dataSources.isEmpty())add(row,"DB_TABLES",label);
            else for(SqlFact.DataSource source:fact.dataSources){
                String tableId=tableId(source,table);
                add(row,"DB_TABLES",label+" / DataSource 후보 "+source.name+" ["+source.id+"] / 테이블 ID "+tableId);
            }
        }
    }

    static String tableLabel(SqlFact fact,SqlFact.TableUse table){return fact.condition+table.table+" / "+table.crud;}

    static String tableId(SqlFact.DataSource source,SqlFact.TableUse table){
        return io.javaapplicationanalyzer.model.StableId.of("TABLE_SCOPE",source.id,table.table);
    }

    private static void add(SemanticEntry row,String key,String value){if(!row.items(key).contains(value))row.add(key,value);}
}

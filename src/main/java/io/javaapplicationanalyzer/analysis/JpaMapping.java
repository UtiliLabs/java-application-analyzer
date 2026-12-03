package io.javaapplicationanalyzer.analysis;


import io.javaapplicationanalyzer.model.SqlFact;
import java.util.*;
import java.util.regex.*;

/** 명시 Entity/Column 매핑과 제한된 JPQL 해석을 담당한다. ORM 생성 SQL은 만들지 않는다. */
final class JpaMapping {
    private static final String ID="[A-Za-z_][A-Za-z0-9_]*";
    private static final Pattern SELECT=Pattern.compile("(?i)^SELECT ("+ID+"(?:\\."+ID+")?(?:\\s*,\\s*"+ID+"\\."+ID+")*) FROM ("+ID+") ("+ID+")(?: WHERE (.+))?$");
    private static final Pattern CONDITION=Pattern.compile("("+ID+")\\.("+ID+")\\s*=\\s*(:"+ID+"|\\?[1-9][0-9]*|"+Pattern.quote(SqlLexicalInput.STRING)+"|"+Pattern.quote(SqlLexicalInput.NUMBER)+"|NULL|TRUE|FALSE)",Pattern.CASE_INSENSITIVE);
    final String type,entity,table,evidence;
    final Map<String,String> columns=new LinkedHashMap<>();
    final Set<String> ids=new LinkedHashSet<>();
    boolean complete;

    /** 실제 소스에 명시된 테이블과 필드만 저장한다. */
    JpaMapping(String type,String entity,String table,String evidence,boolean complete){this.type=type;this.entity=entity;this.table=table;this.evidence=evidence;this.complete=complete;}
    /** 식별자 이외의 동적 표현 및 리터럴은 내보내지 않는다. */
    static boolean identifier(String value){return value!=null&&value.matches(ID);}
    /** 필드별 물리 매핑 근거를 모델에 보존한다. */
    void describe(SemanticEntry row){
        if(!table.isEmpty())row.add("DB_MAPPING",type+" → "+table+" / @Table 선언 / "+evidence);
        for(Map.Entry<String,String> e:columns.entrySet())row.add("DB_MAPPING",type+"."+e.getKey()+" ↔ "+table+"."+e.getValue()+" / @Column 선언"+(ids.contains(e.getKey())?" / @Id":""));
        if(!complete)row.add("DIAGNOSTICS","Entity 매핑 일부 미해결: 암묵 이름/접근자/연관/상속/복합 키는 확정하지 않음");
    }
    /** 기본 Repository 연산은 선언에 따른 CRUD 후보만 기록한다. 실제 SQL 및 save의 INSERT/UPDATE를 확정하지 않는다. */
    void repository(SemanticEntry row,String method){
        describe(row);if(table.isEmpty())return;
        String operation;
        switch(method){case "findById":case "findAll":case "existsById":case "count":operation="R";break;case "deleteById":case "deleteAll":operation="D";break;case "save":operation="C/U 조건부";break;default:return;}
        row.add("DB_TABLES",table+" / "+operation+" / Repository 기본 연산 후보");
        if(method.equals("findById")||method.equals("existsById")||method.equals("deleteById"))for(String id:ids)row.add("DB_READ",table+"."+columns.get(id)+" / ID 조건 후보");
        if(ids.size()==1&&(method.equals("findById")||method.equals("existsById")||method.equals("deleteById"))){
            boolean delete=method.equals("deleteById");
            String column=table+"."+columns.get(ids.iterator().next());
            row.sqlFacts.add(new SqlFact(SqlFact.Language.JPQL,delete?SqlFact.Operation.DELETE:SqlFact.Operation.SELECT,true,"","",
                    Collections.singletonList(new SqlFact.TableUse(table,delete?SqlFact.Crud.D:SqlFact.Crud.R)),
                    Collections.singletonList(new SqlFact.ColumnUse(column,delete?SqlFact.Role.DELETE_CONDITION:SqlFact.Role.WHERE,
                            SqlFact.SourceKind.POSITIONAL_BINDING,"?","",1)),Collections.emptyList(),"",1));
        }
        if(method.equals("findById")||method.equals("findAll"))for(String column:columns.values())row.add("DB_READ",table+"."+column+" / Entity 조회 후보");
        if(method.equals("save"))for(String column:columns.values())row.add("DB_WRITE",table+"."+column+" / 등록·수정 후보 / 보호 미확인");
        row.add("DIAGNOSTICS","ORM 실제 SQL·변경 감지·연관 로딩·실행 결과 미확인");
    }
    /** 단일 Entity와 직접 컬럼/ID 바인딩이 완전히 일치할 때만 JPQL 후보를 반영한다. */
    boolean jpql(SemanticEntry row,String text){
        if(table.isEmpty())return false;
        SqlLexicalInput input;try{input=SqlLexicalInput.read(text,SqlLexicalInput.BindStyle.JPQL);}catch(SqlAnalysisLimit ex){ex.record(row);return false;}if(input==null)return false;
        String normalized=input.safeSql;Matcher m=SELECT.matcher(normalized);if(!m.matches()||!m.group(2).equals(entity))return false;
        String alias=m.group(3);List<String> projections=new ArrayList<>(),conditions=new ArrayList<>(),bindings=new ArrayList<>();List<SqlFact.ColumnUse> facts=new ArrayList<>();
        for(String raw:m.group(1).split("\\s*,\\s*")){
            if(raw.equals(alias)){for(String col:columns.values()){projections.add(table+"."+col+" / Entity 조회 후보");facts.add(new SqlFact.ColumnUse(table+"."+col,SqlFact.Role.PROJECTION,SqlFact.SourceKind.NONE,"",""));}}
            else if(raw.startsWith(alias+".")&&columns.containsKey(raw.substring(alias.length()+1))){String col=table+"."+columns.get(raw.substring(alias.length()+1));projections.add(col+" / JPQL 조회");facts.add(new SqlFact.ColumnUse(col,SqlFact.Role.PROJECTION,SqlFact.SourceKind.NONE,"",""));}else return false;
        }
        if(m.group(4)!=null)for(String raw:m.group(4).split("(?i)\\s+AND\\s+")){
            Matcher c=CONDITION.matcher(raw);if(!c.matches()||!c.group(1).equals(alias)||!columns.containsKey(c.group(2)))return false;
            String column=table+"."+columns.get(c.group(2));String source=c.group(3);facts.add(new SqlFact.ColumnUse(column,SqlFact.Role.PREDICATE,SqlLexicalInput.literal(source)?SqlFact.SourceKind.LITERAL:source.startsWith(":")?SqlFact.SourceKind.NAMED_BINDING:SqlFact.SourceKind.POSITIONAL_BINDING,source,"",source.matches("\\?[1-9][0-9]{0,8}")?Integer.parseInt(source.substring(1)):0));conditions.add(column+" / JPQL 조건");bindings.add(column+" ← "+c.group(3)+(SqlLexicalInput.literal(c.group(3))?" / JPQL 리터럴 값 미출력":" / JPQL 선언 바인딩"));
            if(source.startsWith(":"))SqlSourceAnalyzer.binding(row,column,"#{"+source.substring(1)+"}",SqlFact.Role.PREDICATE.label,"");
        }
        int positions=facts.stream().mapToInt(c->c.position).max().orElse(0);
        row.sqlFacts.add(new SqlFact(SqlFact.Language.JPQL,SqlFact.Operation.SELECT,m.group(4)!=null,normalized,"",Collections.singletonList(new SqlFact.TableUse(table,SqlFact.Crud.R)),facts,complete?Collections.emptyList():Collections.singletonList("Entity 매핑 일부 미해결"),"",positions));
        describe(row);row.add("DB_TABLES",table+" / R / JPQL 매핑 후보");for(String p:projections)row.add("DB_READ",p);for(String p:conditions)row.add("DB_READ",p);for(String b:bindings)row.add("DB_MAPPING",b);
        row.add("SQL","JPQL 선언: "+normalized+" / 실제 SQL 아님");row.add("DIAGNOSTICS","ORM 생성 SQL·실제 바인딩·런타임 명명 전략 미확인");return true;
    }

    boolean jpql(JavaSourceAnalyzer.Row row,String text){LegacyRowBridge bridge=new LegacyRowBridge();boolean result=jpql(bridge.importRow(row),text);bridge.sync();return result;}
}

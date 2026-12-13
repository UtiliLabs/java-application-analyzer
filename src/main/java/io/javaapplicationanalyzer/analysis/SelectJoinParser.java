package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.model.SqlFact;
import java.util.*;
import java.util.regex.*;

/** 정적 SELECT의 명시적 별칭·JOIN·조건 컬럼을 해석하는 제한 파서. DB나 대상 프로젝트는 실행하지 않는다. */
final class SelectJoinParser {
    private static final String IDENT="[A-Za-z_][A-Za-z0-9_]*";
    private static final Pattern SIMPLE_STAR=Pattern.compile("(?i)^SELECT\\s+\\*\\s+FROM\\s+("+IDENT+"(?:\\."+IDENT+")?)(?:\\s+WHERE\\s+.*)?$");
    private static final Set<String> RESERVED=new HashSet<>(Arrays.asList("SELECT","DISTINCT","FROM","AS","INNER","LEFT","RIGHT","FULL","OUTER","CROSS","JOIN","ON","WHERE","AND","OR","GROUP","BY","ORDER","ASC","DESC","HAVING","LIMIT","OFFSET","UNION","NULL","TRUE","FALSE","IS","NOT","IN","BETWEEN","LIKE","COUNT","SUM","MIN","MAX","AVG","EXISTS","WITH","RECURSIVE","MERGE","INTO","USING","WHEN","MATCHED","THEN","UPDATE","SET","INSERT","VALUES","DELETE","FETCH","NEXT","ROWS","ONLY"));
    private static final Set<String> AGGREGATES=new HashSet<>(Arrays.asList("COUNT","SUM","MIN","MAX","AVG"));
    private final List<String> tokens; private int pos; private int queryDepth; private boolean where;private boolean simpleRole;
    private final Map<String,String> aliases=new LinkedHashMap<>();
    private final Set<String> tables=new LinkedHashSet<>();
    private final List<Use> uses=new ArrayList<>();
    /** MERGE의 실제 쓰기 역할과 원천 컬럼/바인딩을 보존한다. */
    private static final class Write {
        final String column,role,source;
        Write(String column,String role,String source){this.column=column;this.role=role;this.source=source;}
    }
    private final List<Write> writes=new ArrayList<>();
    private String mergeTarget;
    private String changeTarget,changeKind;
    private final Set<String> changeColumns=new HashSet<>();
    private final List<Use> projections=new ArrayList<>();
    private final List<String> projectionNames=new ArrayList<>();
    private final Set<String> explicitProjectionNames=new HashSet<>();
    private final List<SelectJoinParser> subqueries=new ArrayList<>();
    private String cteName;
    private Map<String,String> cteColumns=Collections.emptyMap();
    private final Set<String> notes=new LinkedHashSet<>();
    private static final class Use {
        final String qualifier,column,role,bind;
        Use(String qualifier,String column,String role,String bind){this.qualifier=qualifier;this.column=column;this.role=role;this.bind=bind;}
    }
    private SelectJoinParser(List<String> tokens){this.tokens=tokens;}
    /** 전체 문법이 소비될 때만 결과를 반영한다. 미지원 표현을 일부 정상으로 위장하지 않는다. */
    static SqlFact parse(SqlLexicalInput input,boolean simpleRole,java.util.function.Predicate<String> declaredColumn){
        try{SelectJoinParser parser=new SelectJoinParser(input.tokens);parser.simpleRole=simpleRole;parser.query();if(parser.pos!=input.tokens.size())return null;
            SqlFactBuilder facts=new SqlFactBuilder(declaredColumn);parser.collectFacts(facts);
            SqlFact.Operation operation=parser.mergeTarget!=null?SqlFact.Operation.MERGE:parser.changeTarget==null?SqlFact.Operation.SELECT:"C".equals(parser.changeKind)?SqlFact.Operation.INSERT:"U".equals(parser.changeKind)?SqlFact.Operation.UPDATE:SqlFact.Operation.DELETE;
            Matcher star=SIMPLE_STAR.matcher(input.safeSql);
            String table=operation==SqlFact.Operation.SELECT&&facts.tables.size()==1&&star.matches()?star.group(1):"";
            return facts.build(operation,parser.where,input,table);
        }catch(SqlAnalysisLimit ex){throw ex;}catch(IllegalArgumentException ex){return null;}
    }
    /** 단일 비재귀 CTE의 직접 컬럼 투영만 실제 원본 컬럼으로 연결한다. */
    private void query(){
        if(peek("MERGE")){merge();return;}
        if(peek("UPDATE")||peek("DELETE")||peek("INSERT")){change();return;}
        if(accept("WITH")){
            cteName=identifier();expect("AS");expect("(");SelectJoinParser child=subquery();
            if(child.projections.isEmpty())throw invalid();Map<String,String> columns=new LinkedHashMap<>();
            for(int i=0;i<child.projections.size();i++){
                Use projection=child.projections.get(i);String output=child.projectionNames.get(i),source=child.resolveColumn(projection);
                if(!projection.role.equals("조회")||projection.column.equals("*")||source==null||columns.put(upper(output),source)!=null)throw invalid();
            }
            // 재귀 참조 및 중첩 WITH는 지원하지 않는다.
            if(child.referencesTable(cteName))throw invalid();
            cteColumns=columns;subqueries.add(child);
        }
        select();
        if(cteName!=null&&(!aliases.values().stream().anyMatch(table->table.equalsIgnoreCase(cteName))||subqueries.stream().anyMatch(child->child.referencesTable(cteName))))throw invalid();
    }
    private boolean referencesTable(String name){return tables.stream().anyMatch(table->table.equalsIgnoreCase(name))||subqueries.stream().anyMatch(child->child.referencesTable(name));}
    /** 독립적인 서브쿼리의 별칭 범위를 분리한다. 바깥 별칭 참조는 미해결이다. */
    private SelectJoinParser subquery(){
        int start=pos,level=1;while(pos<tokens.size()&&level>0){String token=tokens.get(pos++);if(token.equals("("))level++;else if(token.equals(")"))level--;}
        if(level!=0||pos-start<=1)throw invalid();if(queryDepth>=8)throw new SqlAnalysisLimit("SQL_QUERY_DEPTH_LIMIT",8);SelectJoinParser child=new SelectJoinParser(new ArrayList<>(tokens.subList(start,pos-1)));child.queryDepth=queryDepth+1;
        child.select();if(child.pos!=child.tokens.size()||child.uses.stream().anyMatch(use->!use.qualifier.isEmpty()&&child.resolveColumn(use)==null))throw invalid();return child;
    }
    /** SELECT 목록, FROM 및 명시 JOIN, 제한 조건과 정렬/그룹 선언만 처리한다. */
    private void select(){expect("SELECT");accept("DISTINCT");do{projection();}while(accept(","));expect("FROM");table();
        while(true){if(accept(",")){table();continue;}boolean join=false;if(accept("INNER")){join=true;}else if(accept("LEFT")||accept("RIGHT")||accept("FULL")){accept("OUTER");join=true;}else if(accept("CROSS")){expect("JOIN");table();continue;}
            if(join||peek("JOIN")){expect("JOIN");table();expect("ON");condition("JOIN 조건");}else break;}
        if(accept("WHERE")){where=true;condition(simpleRole?"조건":"WHERE 조건");}if(accept("GROUP")){expect("BY");do{orderOrGroup("GROUP BY");}while(accept(","));}
        if(accept("ORDER")){expect("BY");do{orderOrGroup("ORDER BY");if(!accept("ASC"))accept("DESC");}while(accept(","));}
    }
    /** 집계 함수의 직접 컬럼 인자와 별칭을 구분한다. 별칭을 실제 DB 컬럼으로 오인하지 않는다. */
    private void projection(){
        Use use;
        if(pos+1<tokens.size()&&AGGREGATES.contains(upper(tokens.get(pos)))&&tokens.get(pos+1).equals("(")){String fn=tokens.get(pos++);expect("(");use=column("조회 "+upper(fn));if(use.column.equals("*"))notes.add(fn+"(*) — 개별 컬럼 미확인");else uses.add(use);expect(")");}
        else {use=column("조회");uses.add(use);}
        String name=use.column;if(accept("AS")){name=identifier();explicitProjectionNames.add(upper(name));}else if(pos<tokens.size()&&identifierToken(tokens.get(pos))){name=tokens.get(pos++);explicitProjectionNames.add(upper(name));}
        projections.add(use);projectionNames.add(name);
    }
    /** 정렬 별칭은 직접 투영 컬럼에만 귀속한다. 그룹 별칭은 방언 차이로 미확인 처리한다. */
    private void orderOrGroup(String role){
        Use key=column(role);
        if(!key.qualifier.isEmpty()||!explicitProjectionNames.contains(upper(key.column))){uses.add(key);return;}
        Use matched=null;int count=0;
        for(int i=0;i<projectionNames.size();i++)if(projectionNames.get(i).equalsIgnoreCase(key.column)){matched=projections.get(i);count++;}
        if(role.equals("ORDER BY")&&count==1&&matched.role.equals("조회")&&!matched.column.equals("*"))uses.add(new Use(matched.qualifier,matched.column,role,""));
        else notes.add("정렬·그룹 별칭 귀속 미확인: "+key.column+" / "+role);
    }
    /** 스키마·테이블과 별칭을 등록하되 동명의 다른 테이블이 겹치면 해석을 중단한다. */
    private String table(){String first=identifier(),name=first;if(accept("."))name=first+"."+identifier();String alias=name.substring(name.lastIndexOf('.')+1);if(accept("AS"))alias=identifier();else if(pos<tokens.size()&&identifierToken(tokens.get(pos)))alias=tokens.get(pos++);String key=upper(alias);if(aliases.put(key,name)!=null)throw invalid();if(cteName==null||!name.equalsIgnoreCase(cteName))tables.add(name);return name;}
    /** 단일 대상의 UPDATE/DELETE 및 INSERT SELECT를 분석한다. 조인 변경·벤더 확장은 거부한다. */
    private void change(){
        if(accept("INSERT")){
            expect("INTO");changeTarget=table();changeKind="C";expect("(");
            List<String> columns=new ArrayList<>();do{String name=identifier();if(!changeColumns.add(upper(name)))throw invalid();columns.add(name);}while(accept(","));expect(")");
            if(accept("VALUES")){
                // 단일 행 INSERT의 컬럼 순서와 바인딩/리터럴을 같은 토큰 문법으로 처리한다.
                expect("(");for(int i=0;i<columns.size();i++){if(i>0)expect(",");if(pos>=tokens.size())throw invalid();String token=tokens.get(pos++);if(!token.startsWith("#{")&&!SqlLexicalInput.positional(token)&&!SqlLexicalInput.literal(token))throw invalid();writes.add(new Write(changeTarget+"."+columns.get(i),"등록",token));}expect(")");return;
            }
            // SELECT 별칭을 INSERT 대상과 섞지 않고 별도 범위로 파싱한다.
            SelectJoinParser child=new SelectJoinParser(new ArrayList<>(tokens.subList(pos,tokens.size())));child.queryDepth=queryDepth+1;child.select();
            if(child.pos!=child.tokens.size()||child.projections.size()!=columns.size())throw invalid();
            for(int i=0;i<columns.size();i++){Use projection=child.projections.get(i);String origin=child.resolveColumn(projection);if(origin==null||!projection.role.equals("조회"))throw invalid();writes.add(new Write(changeTarget+"."+columns.get(i),"등록",origin));}
            subqueries.add(child);pos=tokens.size();return;
        }
        if(accept("UPDATE")){
            changeKind="U";changeTarget=table();expect("SET");
            do{Use target=column("수정");String destination=resolveColumn(target);if(destination==null||!changeColumns.add(upper(destination)))throw invalid();expect("=");
                writes.add(new Write(destination,"수정",updateValue(0)));
            }while(accept(","));
        }else {expect("DELETE");expect("FROM");changeKind="D";changeTarget=table();}
        if(accept("WHERE")){where=true;condition(changeKind.equals("D")?"삭제 조건":simpleRole?"조건":"WHERE 조건");}
        if(uses.stream().anyMatch(use->resolveColumn(use)==null))throw invalid();
    }
    /** 유한 산술 갱신의 컬럼과 WHERE 순번은 유지하고 산술 값을 단일 바인딩으로 간주하지 않는다. */
    private String updateValue(int depth){
        if(depth>8)throw new SqlAnalysisLimit("SQL_EXPRESSION_DEPTH_LIMIT",8);
        String direct=updateOperand(depth);
        boolean arithmetic=direct.isEmpty();
        while(peek("+")||peek("-")||peek("*")||peek("/")){
            pos++;
            updateOperand(depth);
            arithmetic=true;
        }
        if(arithmetic)notes.add("UPDATE 산술식의 입력과 최종 값 관계 미확정");
        return arithmetic?"":direct;
    }
    private String updateOperand(int depth){
        if(accept("(")){
            String value=updateValue(depth+1);
            expect(")");
            return value;
        }
        if(accept("+")||accept("-")){
            if(depth>=8)throw new SqlAnalysisLimit("SQL_EXPRESSION_DEPTH_LIMIT",8);
            updateOperand(depth+1);
            return "";
        }
        if(pos>=tokens.size())throw invalid();
        String token=tokens.get(pos);
        if(token.startsWith("#{")||SqlLexicalInput.positional(token)||SqlLexicalInput.literal(token)){
            pos++;
            return token;
        }
        Use source=column("수정 원천");
        String origin=resolveColumn(source);
        if(origin==null||source.column.equals("*"))throw invalid();
        uses.add(source);
        return origin;
    }
    /** 두 명시 테이블의 동등 JOIN 조건, MATCHED UPDATE와 NOT MATCHED INSERT의 유한 패턴을 해석한다. */
    private void merge(){
        expect("MERGE");expect("INTO");mergeTarget=table();expect("USING");String source=table();
        if(mergeTarget.equalsIgnoreCase(source))throw invalid();
        expect("ON");boolean parentheses=accept("(");
        do{
            Use left=column("MERGE ON 조건" );expect("=");Use right=column("MERGE ON 조건");
            String l=aliases.get(upper(left.qualifier)),r=aliases.get(upper(right.qualifier));
            if(left.column.equals("*")||right.column.equals("*")||!(mergeTarget.equals(l)&&source.equals(r)||source.equals(l)&&mergeTarget.equals(r)))throw invalid();
            uses.add(left);uses.add(right);
        }while(accept("AND"));
        if(parentheses)expect(")");boolean updated=false,inserted=false;
        while(accept("WHEN")){
            if(accept("NOT")){
                if(inserted)throw invalid();inserted=true;expect("MATCHED");expect("THEN");expect("INSERT");expect("(");
                List<String> columns=new ArrayList<>();Set<String> names=new HashSet<>();do{String col=identifier();if(!names.add(upper(col)))throw invalid();columns.add(col);}while(accept(","));expect(")");expect("VALUES");expect("(");
                for(int i=0;i<columns.size();i++){if(i>0)expect(",");mergeWrite(mergeTarget+"."+columns.get(i),"등록");}expect(")");
            }else{
                if(updated)throw invalid();updated=true;expect("MATCHED");expect("THEN");expect("UPDATE");expect("SET");Set<String> names=new HashSet<>();
                do{Use target=column("수정");if(target.column.equals("*")||!target.qualifier.isEmpty()&&!mergeTarget.equals(aliases.get(upper(target.qualifier)))||!names.add(upper(target.column)))throw invalid();expect("=");mergeWrite(mergeTarget+"."+target.column,"수정");}while(accept(","));
            }
        }
        if(!updated&&!inserted)throw invalid();notes.add("MERGE 조건별 CRUD 선언 후보 / 실제 매칭·영향 행 미확인");
    }
    /** 값은 바인딩, 안전한 리터럴 종류 또는 명시된 컬럼으로 해석한다. 복합 표현은 미지원이다. */
    private void mergeWrite(String destination,String role){
        if(pos>=tokens.size())throw invalid();String token=tokens.get(pos);
        if(token.startsWith("#{")||SqlLexicalInput.positional(token)||SqlLexicalInput.literal(token)){pos++;writes.add(new Write(destination,role,token));return;}
        Use read=column("MERGE "+role+" 원천");String origin=resolveColumn(read);
        if(read.qualifier.isEmpty()||origin==null)throw invalid();uses.add(read);writes.add(new Write(destination,role,origin));
    }
    /** AND/OR, 괄호, 직접 비교·IS NULL만 지원하며 파라미터와 컬럼 역할을 보존한다. */
    private void condition(String role){term(role,0);while(accept("AND")||accept("OR"))term(role,0);}
    private void term(String role,int depth){if(depth>16)throw new SqlAnalysisLimit("SQL_PREDICATE_DEPTH_LIMIT",16);if(accept("(")){term(role,depth+1);while(accept("AND")||accept("OR"))term(role,depth+1);expect(")");return;}
        boolean notExists=peek("NOT")&&pos+1<tokens.size()&&tokens.get(pos+1).equalsIgnoreCase("EXISTS");if(notExists)pos++;
        if(accept("EXISTS")){expect("(");SelectJoinParser child=subquery();subqueries.add(child);return;}
        Use left=column(role);if(left.column.equals("*"))throw invalid();if(accept("IS")){accept("NOT");expect("NULL");uses.add(left);return;}
        boolean negated=accept("NOT");
        if(accept("IN")){expect("(");if(peek("SELECT")){SelectJoinParser child=subquery();if(child.projections.size()!=1||child.projections.get(0).column.equals("*"))throw invalid();subqueries.add(child);uses.add(left);}
            else {do{operand(left,role);}while(accept(","));expect(")");}return;}
        if(accept("BETWEEN")){operand(left,role);expect("AND");operand(left,role);return;}
        if(accept("LIKE")){operand(left,role);return;}
        if(negated||!(accept("=")||accept("<")||accept(">")||accept("<=")||accept(">=")||accept("<>")||accept("!=")))throw invalid();
        operand(left,role);
    }
    /** 피연산자의 값은 토큰화 시 종류만 남긴다. 리터럴을 컬럼이나 요청 바인딩으로 오인하지 않는다. */
    private void operand(Use left,String role){
        if(pos>=tokens.size())throw invalid();String token=tokens.get(pos);
        if(token.startsWith("#{")||SqlLexicalInput.positional(token)){pos++;uses.add(new Use(left.qualifier,left.column,role,token));}
        else if(SqlLexicalInput.literal(token)){pos++;uses.add(new Use(left.qualifier,left.column,role,token));}
        else {uses.add(left);Use right=column(role);if(right.column.equals("*"))throw invalid();uses.add(right);}
    }
    /** 별칭 또는 무수식 컬럼을 읽고 실제 귀속은 FROM 분석 후에 판단한다. */
    private Use column(String role){if(accept("*"))return new Use("","*",role,"");String first=identifier();if(accept(".")){String col=accept("*")?"*":identifier();return new Use(first,col,role,"");}return new Use("",first,role,"");}
    /** 구문 전체가 해석된 뒤 귀속이 명확한 컬럼만 반영하며 모호성은 진단으로 보존한다. */
    private String resolveColumn(Use use){
        String table=use.qualifier.isEmpty()?(aliases.size()==1?aliases.values().iterator().next():null):aliases.get(upper(use.qualifier));
        if(table==null||use.column.equals("*"))return null;
        if(cteName!=null&&table.equalsIgnoreCase(cteName))return cteColumns.get(upper(use.column));
        return table+"."+use.column;
    }
    /** 모든 하위 범위의 실제 테이블과 컬럼을 독립적으로 투영한다. CTE 별칭은 DB 테이블이 아니다. */
    private void collectFacts(SqlFactBuilder facts){
        for(SelectJoinParser child:subqueries)child.collectFacts(facts);
        for(String table:tables){if(changeTarget!=null&&table.equals(changeTarget))continue;facts.table(table,"R");}
        if(changeTarget!=null)facts.table(changeTarget,changeKind);
        for(Use use:uses){String column=resolveColumn(use);if(use.column.equals("*")){notes.add("SELECT * 컬럼 미확인"+(use.qualifier.isEmpty()?"":" / 별칭 "+use.qualifier));continue;}
            if(column==null){notes.add("컬럼 귀속 미확인: "+(use.qualifier.isEmpty()?"":use.qualifier+".")+use.column+" / "+use.role);continue;}
            facts.column(column,use.role,use.bind,"");
        }
        for(Write write:writes){
            if(mergeTarget!=null)facts.table(mergeTarget,write.role.equals("수정")?"U":"C");
            facts.column(write.column,write.role,write.source,mergeTarget==null?"":"MERGE "+write.role+" 분기 후보");
        }
        facts.diagnostics.addAll(notes);
    }
    private String identifier(){if(pos>=tokens.size()||!identifierToken(tokens.get(pos)))throw invalid();return tokens.get(pos++);}
    private static boolean identifierToken(String token){return token.matches(IDENT)&&!RESERVED.contains(upper(token));}
    private boolean peek(String text){return pos<tokens.size()&&tokens.get(pos).equalsIgnoreCase(text);}
    private boolean accept(String text){if(!peek(text))return false;pos++;return true;}
    private void expect(String text){if(!accept(text))throw invalid();}
    private static String upper(String text){return text.toUpperCase(Locale.ROOT);}
    private static IllegalArgumentException invalid(){return new IllegalArgumentException("지원 SELECT/MERGE 문법 불일치");}
}

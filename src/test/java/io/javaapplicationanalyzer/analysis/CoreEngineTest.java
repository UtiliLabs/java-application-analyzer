package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.config.Settings;
import io.javaapplicationanalyzer.discovery.SourceScanner;
import io.javaapplicationanalyzer.model.*;
import io.javaapplicationanalyzer.report.*;
import io.javaapplicationanalyzer.config.JsonReader;
import io.javaapplicationanalyzer.analysis.JavaSourceAnalyzer.Row;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;

/** 리터럴에 의존하지 않는 SQL 의미, 심볼/호출 식별자 및 실행 범위의 독립 정답 시험. */
public final class CoreEngineTest {
    private static int checks;
    private static void check(boolean yes,String message){if(!yes)throw new AssertionError(message);checks++;}
    private static void write(Path root,String name,String text)throws Exception{Files.write(root.resolve(name),text.getBytes(StandardCharsets.UTF_8));}
    private static SqlFact sql(String text){SqlFact f=SqlSourceAnalyzer.parseStatement(text);check(f!=null,"supported SQL shape");return f;}
    private static Set<String> columns(SqlFact fact){Set<String> result=new TreeSet<>();for(SqlFact.ColumnUse c:fact.columns)result.add(c.column+"|"+c.role.name()+"|"+c.sourceKind.name()+"|"+c.source);return result;}
    private static Row api(JavaSourceAnalyzer.Result r,String path){return r.rows.stream().filter(row->row.get("ROW_TYPE").equals("API")&&row.get("PATH").equals(path)).findFirst().orElseThrow(()->new AssertionError(path));}
    private static void immutable(Runnable mutation,String label){try{mutation.run();throw new AssertionError(label);}catch(UnsupportedOperationException expected){checks++;}}
    @SuppressWarnings("unchecked") private static Map<String,Object> map(Object value){return (Map<String,Object>)value;}
    @SuppressWarnings("unchecked") private static List<Object> list(Object value){return (List<Object>)value;}
    private static String repeat(String value,int n){StringBuilder out=new StringBuilder();for(int i=0;i<n;i++)out.append(value);return out.toString();}
    private static void limit(String sql,String code){
        Row row=SqlSourceAnalyzer.javaStatement(Settings.defaults(),"Member.read","member.read","member.read","Member.java:1","JDBC",sql,false,FindingScope.file("Member.java"));
        check(row.sqlFacts.isEmpty(),code+" must not confirm partial shape");
        check(row.analysisDiagnostics.size()==1&&row.analysisDiagnostics.get(0).code.equals(code)&&row.analysisDiagnostics.get(0).path.equals("Member.java")&&row.analysisDiagnostics.get(0).confidence==Confidence.PARTIAL,code+" typed diagnostic");
        check(row.get("DIAGNOSTICS").contains(code)&&!row.get("SQL").contains("PRIVATE_SQL_VALUE"),code+" safe visible diagnostic");
    }
    /** 방언 표현이 확인된 ANSI 컬럼과 위치 바인딩까지 지우지 않는지 확인한다. */
    private static void dialectFixtures()throws Exception{
        String ansi="SELECT phone FROM customer WHERE id=?";
        Map<String,String> unsupported=new LinkedHashMap<>();
        unsupported.put("MSSQL","SELECT TOP 1 phone FROM customer WHERE id=?");
        unsupported.put("MySQL",ansi+" LIMIT 1");
        unsupported.put("PostgreSQL","SELECT phone::text FROM customer WHERE id=?");
        unsupported.put("MariaDB","INSERT INTO customer (id,phone) VALUES (?,?) RETURNING id");
        unsupported.put("DB2",ansi+" FETCH FIRST 1 ROW ONLY");
        for(Map.Entry<String,String> fixture:unsupported.entrySet()){
            check(SqlSourceAnalyzer.parseStatement(ansi).confidence==Confidence.CONFIRMED,fixture.getKey()+" shared ANSI statement");
            check(SqlSourceAnalyzer.parseStatement(fixture.getValue())==null,fixture.getKey()+" unsupported syntax stays unresolved");
        }
        Path root=Files.createTempDirectory("jaa-sql-dialect-");
        try{
            write(root,"schema.sql","CREATE TABLE customer (id BIGINT,phone VARCHAR(30),parent_id BIGINT);"
                    +"CREATE TABLE ledger (id BIGINT,rownum BIGINT);");
            write(root,"Mapper.xml","<mapper namespace=\"example.Lookup\"><select id=\"oracle\">SELECT phone FROM customer WHERE id=#{id} AND ROWNUM &lt;= 1</select></mapper>");
            write(root,"Api.java","import org.springframework.web.bind.annotation.*; import org.springframework.jdbc.core.JdbcTemplate;"
                    +"@RestController class Api { JdbcTemplate jdbc;"
                    +"@GetMapping(\"/oracle\") Object lookup(@RequestParam long id){return jdbc.queryForList(\""+ansi+" AND ROWNUM <= 1\",id);}"
                    +"@GetMapping(\"/declared\") Object declared(@RequestParam long id){return jdbc.queryForList(\"SELECT t.rownum FROM ledger t WHERE t.rownum=?\",id);}"
                    +"}");
            JavaSourceAnalyzer.Result result=AnalysisPipeline.analyze(new SourceScanner().scan(root),Settings.defaults()).analysis;
            Row oracle=api(result,"/oracle"),declared=api(result,"/declared");
            SqlFact shape=oracle.relatedSql.values().iterator().next().sqlFacts.get(0);
            check(shape.confidence==Confidence.PARTIAL&&shape.diagnostics.stream().anyMatch(value->value.contains("ROWNUM")),
                    "Oracle pseudocolumn carries a partial dialect diagnostic");
            check(shape.columns.stream().noneMatch(c->c.column.equalsIgnoreCase("customer.ROWNUM"))
                    &&!oracle.get("DB_READ").contains("customer.ROWNUM"),"Oracle pseudocolumn is never a customer column");
            check(shape.columns.stream().anyMatch(c->c.column.equals("customer.phone")&&c.role==SqlFact.Role.PROJECTION)
                    &&shape.columns.stream().anyMatch(c->c.column.equals("customer.id")&&c.position==1)
                    &&oracle.flowFacts.stream().anyMatch(flow->flow.destination.contains("customer.id")&&flow.destination.contains("JDBC #1")),
                    "Oracle WHERE keeps the projection and JDBC binding");
            SqlFact explicit=declared.relatedSql.values().iterator().next().sqlFacts.get(0);
            check(explicit.confidence==Confidence.CONFIRMED&&explicit.columns.stream().anyMatch(c->c.column.equalsIgnoreCase("ledger.rownum")&&c.position==1),
                    "DDL-established ordinary column is preserved");
            SqlFact mapper=result.rows.stream().filter(row->row.get("SQL").contains("example.Lookup.oracle"))
                    .filter(row->!row.sqlFacts.isEmpty()).findFirst().get().sqlFacts.get(0);
            check(mapper.confidence==Confidence.PARTIAL&&mapper.columns.stream().anyMatch(c->c.column.equals("customer.id")&&c.source.equals("#{id}"))
                    &&mapper.columns.stream().noneMatch(c->c.column.equalsIgnoreCase("customer.ROWNUM")),"MyBatis uses the same dialect resolution");
        }finally{try(java.util.stream.Stream<Path> paths=Files.walk(root)){
            for(Path path:paths.sorted(Comparator.reverseOrder()).toArray(Path[]::new))Files.deleteIfExists(path);
        }}
    }
    private static void genericResponseProof()throws Exception{
        Path root=Files.createTempDirectory("jaa-generic-qa-");
        try{
            write(root,"Api.java","import org.springframework.web.bind.annotation.*; @RestController class Api extends Base {"
                    +"<T> T pass(T x){return x;} <T> T pass(T x,int ignored){return null;} static <T> T same(T x){return x;}"
                    +"<T> T[] collect(T... x){return x;}"
                    +"@GetMapping(\"/base\") String a(@RequestParam String phoneNo){return inherited(phoneNo); }"
                    +"@GetMapping(\"/chain\") String b(@RequestParam String email){return same(pass(email));}"
                    +"@GetMapping(\"/varargs\") String c(@RequestParam String phoneNo){return collect(phoneNo)[0];}"
                    +"@GetMapping(\"/constructor\") String d(@RequestParam String phoneNo){return new Box<>(phoneNo).read();}"
                    +"} class Base {<T> T inherited(T input){return input;}} class Box<T>{T value;Box(T input){this.value=input;}T read(){return value;}}");
            JavaSourceAnalyzer.Result result=new JavaSourceAnalyzer().analyze(new SourceScanner().scan(root),null);
            for(String path:Arrays.asList("/base","/chain","/varargs","/constructor"))
                check(api(result,path).get("RES_PI").equals("Y"),"generic return provenance "+path);
        }finally{try(java.util.stream.Stream<Path> files=Files.walk(root)){for(Path file:files.sorted(Comparator.reverseOrder()).toArray(Path[]::new))Files.deleteIfExists(file);}}
    }
    public static void main(String[] args)throws Exception{
        genericResponseProof();
        dialectFixtures();
        String query="SELECT id, name FROM member WHERE status = 'ACTIVE' AND id = #{id}";
        Set<String> expected=new TreeSet<>(Arrays.asList("member.id|PROJECTION|NONE|","member.name|PROJECTION|NONE|","member.status|PREDICATE|LITERAL|'[REDACTED]'","member.id|PREDICATE|NAMED_BINDING|#{id}"));
        SqlFact fact=sql(query);check(fact.operation==SqlFact.Operation.SELECT&&fact.where&&fact.confidence==Confidence.CONFIRMED,"structure only confirmed");
        check(fact.tables.size()==1&&fact.tables.get(0).table.equals("member")&&fact.tables.get(0).crud==SqlFact.Crud.R,"literal query table role");
        check(columns(fact).equals(expected),"exact literal query columns and roles: "+columns(fact));
        check(!fact.safeStatement.contains("ACTIVE"),"raw SQL literal not retained");
        immutable(()->fact.columns.clear(),"immutable columns");immutable(()->fact.tables.clear(),"immutable tables");immutable(()->fact.diagnostics.add("x"),"immutable diagnostics");
        SqlFact changed=sql(query.replace("ACTIVE","a''b WHERE id = #{ghost} 9876543210123456"));
        check(columns(changed).equals(expected)&&changed.safeStatement.equals(fact.safeStatement),"literal text cannot affect structure or introduce bind");
        SqlFact number=sql("UPDATE member SET status = 'WHERE id = #{ghost}', id = -123456789.01e+2");
        check(number.operation==SqlFact.Operation.UPDATE&&!number.where&&columns(number).contains("member.id|UPDATE|LITERAL|[NUMBER]"),"literal WHERE not predicate");
        check(!number.safeStatement.contains("123456789")&&!number.safeStatement.contains("ghost"),"numeric and fake binding masked");
        Row unbounded=SqlSourceAnalyzer.javaStatement(Settings.defaults(),"Member.update","member.update","member.update","Member.java:1","JDBC","UPDATE member SET status = 'WHERE id = #{ghost}'",false,FindingScope.file("Member.java"));
        check(unbounded.issueRecords.values().stream().anyMatch(r->r.issueRule.equals("SQL_UNBOUNDED")),"unbounded mutation security rule sees structure");
        SqlFact join=sql("SELECT m.id, a.name FROM member m JOIN account a ON m.id = a.member_id WHERE m.status IN ('x','y') AND a.id = #{key}");
        check(join.tables.size()==2&&columns(join).contains("member.id|JOIN|NONE|")&&columns(join).contains("account.member_id|JOIN|NONE|")&&join.columns.stream().anyMatch(c->c.column.equals("member.status")&&c.role==SqlFact.Role.WHERE),"join literal condition and alias");
        SqlFact nativeQuery=SqlSourceAnalyzer.parseStatement("SELECT id FROM member WHERE status = ':notABind' AND id = :id",SqlLexicalInput.BindStyle.JPA_NATIVE);
        check(nativeQuery!=null&&columns(nativeQuery).contains("member.id|PREDICATE|NAMED_BINDING|#{id}")&&!nativeQuery.safeStatement.contains("notABind"),"native JPA lexer outside quotes");
        SqlFact positional=SqlSourceAnalyzer.parseStatement("SELECT id FROM member WHERE id = ?1",SqlLexicalInput.BindStyle.JPA_NATIVE);
        check(positional!=null&&positional.safeStatement.endsWith("#{position1}"),"positional JPA compatibility");
        JpaMapping jpa=new JpaMapping("sample.Member","Member","member","Member.java:1",true);jpa.columns.put("id","id");jpa.columns.put("status","status");
        Row jpql=new Row("jpql","UNLINKED","DB·SQL");check(jpa.jpql(jpql,"SELECT m.id FROM Member m WHERE m.status = 'ACTIVE' AND m.id = :id")&&jpql.get("DB_READ").contains("member.status / JPQL 조건")&&!jpql.get("SQL").contains("ACTIVE"),"JPQL literal and property mapping");check(jpql.sqlFacts.size()==1&&jpql.sqlFacts.get(0).language==SqlFact.Language.JPQL&&jpql.sqlFacts.get(0).confidence==Confidence.INFERRED&&columns(jpql.sqlFacts.get(0)).contains("member.id|PREDICATE|NAMED_BINDING|:id"),"typed JPQL mapping is inferred, not generated SQL");
        for(String bad:Arrays.asList("SELECT id FROM member WHERE status = 'broken","SELECT id FROM member WHERE status = 'x\\'y'","SELECT id FROM \"member\"","SELECT id FROM member; DELETE FROM member","SELECT id FROM member WHERE status = ${status}","SELECT id FROM member /* dialect */","SELECT id FROM member WHERE id = 123abc","SELECT FROM FROM member","UPDATE member SET id = 1, id = 2","INSERT INTO member (id,id) VALUES (1,2)","SELECT id FROM member WHERE id = #{a..b}"))check(SqlSourceAnalyzer.parseStatement(bad)==null,"ambiguous or invalid SQL not confirmed: "+bad);
        SqlFact ordered=sql("UPDATE member SET name = ? WHERE id IN (?,?) AND status = '?'");
        Map<Integer,String> positions=new TreeMap<>();for(SqlFact.ColumnUse use:ordered.columns)if(use.position>0)positions.put(use.position,use.column+"|"+use.role);
        check(positions.size()==3&&positions.get(1).equals("member.name|UPDATE")&&positions.get(2).equals("member.id|WHERE")&&positions.get(3).equals("member.id|WHERE"),"placeholder order independent of parser traversal and repeated column");
        check(ordered.safeStatement.equals("UPDATE member SET name = ? WHERE id IN (?,?) AND status = '[REDACTED]'"),"public SQL preserves original placeholder syntax");
        SqlFact nestedPosition=sql("SELECT id FROM member WHERE id = ? AND EXISTS (SELECT name FROM account WHERE name = ?) AND status = ?");
        check(nestedPosition.columns.stream().anyMatch(c->c.column.equals("account.name")&&c.position==2)&&nestedPosition.columns.stream().anyMatch(c->c.column.equals("member.status")&&c.position==3),"subquery retains source order");
        limit("SELECT id FROM member WHERE status = 'PRIVATE_SQL_VALUE"+repeat("x",2048)+"'","SQL_LENGTH_LIMIT");
        limit("SELECT "+repeat("id,",256)+"id FROM member","SQL_TOKEN_LIMIT");
        limit("SELECT id FROM member WHERE "+repeat("(",17)+"id = 1"+repeat(")",17),"SQL_PREDICATE_DEPTH_LIMIT");
        String nested="SELECT id FROM member";for(int i=0;i<9;i++)nested="SELECT id FROM member WHERE EXISTS ("+nested+")";
        limit(nested,"SQL_QUERY_DEPTH_LIMIT");
        check(SqlSourceAnalyzer.parseStatement("SELECT id FROM member WHERE "+repeat("(",16)+"id = 1"+repeat(")",16))!=null,"predicate depth boundary accepted");
        Path temp=Files.createTempDirectory("jaa-core-");try{
            Path root=Files.createDirectory(temp.resolve("source"));
            String java="package sample; import org.springframework.web.bind.annotation.*; import org.apache.ibatis.annotations.*; import org.springframework.jdbc.core.JdbcTemplate; "
                +"@RestController class Api { Worker worker; JdbcTemplate jdbc; "
                +"@GetMapping(\"/one\") void one(@RequestParam int id){worker.read(id);} "
                +"@GetMapping(\"/two\") void two(@RequestParam int id){worker.read(id);} "
                +"@GetMapping(\"/anno\") void anno(@RequestParam int id){worker.anno(id);} "
                +"@GetMapping(\"/jdbc\") void jdbc(@RequestParam int id){jdbc.queryForList(\"SELECT id, name FROM member WHERE status = 'JDBC_SECRET_123456789' AND id = ?\",id);} "
                +"@GetMapping(\"/jdbc-update\") void update(@RequestParam String phoneNo,@RequestParam int id){jdbc.update(\"UPDATE member SET phone = ? WHERE id = ?\",phoneNo,id);} "
                +"@GetMapping(\"/jdbc-typed\") void typed(@RequestParam int id){jdbc.queryForObject(\"SELECT name FROM member WHERE id = ?\",String.class,id);} "
                +"@GetMapping(\"/jdbc-count\") void count(@RequestParam int id){jdbc.queryForList(\"SELECT name FROM member WHERE id = ? AND status = ?\",id);} "
                +"@GetMapping(\"/jdbc-array\") void array(@RequestParam int id){jdbc.queryForList(\"SELECT name FROM member WHERE id = ?\",new Object[]{id});} "
                +"@GetMapping(\"/jdbc-swap\") void swap(@RequestParam int id,@RequestParam int other){jdbc.queryForList(\"SELECT name FROM member WHERE id IN (?,?)\",other,id);}} "
                +"class Worker { Mapper mapper; void read(int id){mapper.read(id);} void anno(int id){mapper.anno(id);} } "
                +"interface Mapper {void read(@Param(\"id\") int id); @Select(\"SELECT id, name FROM member WHERE status = 'ANNOTATION_SECRET_123456789' AND id = #{id}\") void anno(@Param(\"id\") int id);}";
            write(root,"Api.java",java);write(root,"Mapper.xml","<mapper namespace=\"sample.Mapper\"><select id=\"read\">"+query.replace("ACTIVE","XML_SECRET_123456789")+"</select></mapper>");
            Settings settings=Settings.defaults();Inventory inventory=new SourceScanner().scan(root);
            AnalysisPipeline.Result pipeline=AnalysisPipeline.analyze(inventory,settings);
            JavaSourceAnalyzer.Result r=pipeline.analysis;Row one=api(r,"/one"),two=api(r,"/two"),anno=api(r,"/anno"),jdbc=api(r,"/jdbc");
            for(Row row:Arrays.asList(one,two,anno)){
                check(row.relatedSql.size()==1,"one exact mapper connection "+row.get("PATH"));
                Row statement=row.relatedSql.values().iterator().next();check(statement.sqlFacts.size()==1&&columns(statement.sqlFacts.get(0)).equals(expected),"XML/annotation same independent semantics");
                check(row.flowFacts.stream().anyMatch(f->f.source.equals("id")&&f.destination.startsWith("member.id / 조건")),"actual request source reaches bound predicate");
                check(row.flowFacts.stream().noneMatch(f->f.destination.startsWith("member.status")),"literal is not request source");
            }
            check(jdbc.relatedSql.size()==1&&jdbc.relatedSql.values().iterator().next().sqlFacts.get(0).columns.stream().anyMatch(c->c.column.equals("member.id")&&c.sourceKind==SqlFact.SourceKind.POSITIONAL_BINDING),"JDBC shape with positional bind");
            check(jdbc.flowFacts.stream().anyMatch(f->f.source.equals("id")&&f.destination.startsWith("member.id / 조건 / JDBC #1")),"JDBC direct input reaches first placeholder");
            Row update=api(r,"/jdbc-update"),typed=api(r,"/jdbc-typed"),count=api(r,"/jdbc-count"),array=api(r,"/jdbc-array"),swap=api(r,"/jdbc-swap");
            check(update.flowFacts.stream().anyMatch(f->f.source.equals("phoneNo")&&f.destination.startsWith("member.phone / 수정 / JDBC #1")),"JDBC update data flow");
            check(update.flowFacts.stream().anyMatch(f->f.source.equals("id")&&f.destination.startsWith("member.id / 조건 / JDBC #2")),"JDBC update predicate separate");
            check(typed.flowFacts.stream().anyMatch(f->f.source.equals("id")&&f.destination.contains("JDBC #1")),"JDBC result class is not a bound argument");
            check(count.flowFacts.stream().noneMatch(f->f.destination.contains("JDBC #"))&&count.get("DIAGNOSTICS").contains("JDBC 위치 인자 개수 불일치"),"JDBC count mismatch not linked");
            check(array.flowFacts.stream().noneMatch(f->f.destination.contains("JDBC #")),"JDBC array overload not inferred");
            check(swap.flowFacts.stream().anyMatch(f->f.source.equals("other")&&f.destination.contains("JDBC #1"))&&swap.flowFacts.stream().anyMatch(f->f.source.equals("id")&&f.destination.contains("JDBC #2")),"JDBC repeated column maps by source order");
            Map<String,SymbolFact> symbols=new HashMap<>();for(SymbolFact s:r.symbols())check(symbols.put(s.id,s)==null,"unique symbol ID");
            check(r.symbols().stream().anyMatch(s->s.kind==SymbolFact.Kind.METHOD&&s.name.equals("read")&&s.signature.contains("int")),"typed method declaration");
            check(r.symbols().stream().anyMatch(s->s.kind==SymbolFact.Kind.PARAMETER&&s.name.equals("id")&&s.declaredType.equals("int")&&symbols.containsKey(s.ownerId)),"typed parameter owner");
            for(Row row:Arrays.asList(one,two,anno))for(CallFact call:row.callFacts)check(symbols.containsKey(call.callerId)&&symbols.containsKey(call.calleeId)&&call.confidence==Confidence.INFERRED,"call endpoints use declaration IDs");
            check(one.callFacts.size()==2&&two.callFacts.size()==2&&one.callFacts.get(1)==two.callFacts.get(1),"shared method static summary reused, same immutable edge");
            check(!one.get("CALL_PATH").contains("대상 미귀속")&&!two.get("CALL_PATH").contains("대상 미귀속"),
                    "the report does not also publish resolved service and Mapper calls as unbound");
            immutable(()->r.symbols().clear(),"immutable declaration snapshot");
            check(r.diagnostics.stream().anyMatch(d->d.code.equals("JAVA_FLOW_COVERAGE")&&d.path.equals("Api.java")),"real method-body scope limitation");
            check(r.diagnostics.stream().noneMatch(d->d.code.equals("ANALYSIS_SCOPE"))&&pipeline.declarations.diagnostics.stream().noneMatch(d->d.code.equals("ANALYSIS_NOT_IMPLEMENTED")),"old global sentinel removed");
            Path output=Files.createDirectory(temp.resolve("out"));AnalysisOutcome outcome=new AnalysisReporter().write(output,pipeline.declarations,r,new OutputPlan("json",null),settings);
            check(outcome==AnalysisOutcome.PARTIAL,"known partial scope not promoted");
            String json=new String(Files.readAllBytes(output.resolve("analysis-result.json")),StandardCharsets.UTF_8);
            check(!json.contains("XML_SECRET_123456789")&&!json.contains("ANNOTATION_SECRET_123456789")&&!json.contains("JDBC_SECRET_123456789"),"all channels exclude literal seeds in JSON");
            Map<String,Object> model=map(JsonReader.parse(json));check(list(model.get("symbols")).size()==r.symbols().size(),"symbol export all declarations");
            Map<String,Object> record=list(model.get("records")).stream().map(CoreEngineTest::map).filter(x->"/one".equals(map(x.get("fields")).get("PATH"))).findFirst().orElseThrow(AssertionError::new);
            List<Object> sqlShapes=list(map(record.get("facts")).get("sqlShapes"));check(sqlShapes.size()==1&&list(map(sqlShapes.get(0)).get("columns")).size()==4,"export exact linked SQL shape");
            // 서로 다른 실행의 타입/메서드 캐시가 재사용되지 않아야 한다.
            JavaSourceAnalyzer analyzer=new JavaSourceAnalyzer();JavaSourceAnalyzer.Result before=analyzer.analyze(inventory,null);
            Path other=Files.createDirectory(temp.resolve("other"));write(other,"Other.java","class Other { int only; }");JavaSourceAnalyzer.Result after=analyzer.analyze(new SourceScanner().scan(other),null);
            check(!before.symbols().isEmpty()&&after.symbols().size()==2&&after.symbols().stream().noneMatch(s->s.file.equals("Api.java")),"per-run symbol/cache isolation");
            check(AnalysisOutcome.resolve(Collections.emptyList(),false,false).exitCode==0&&AnalysisOutcome.resolve(Collections.emptyList(),false,true).exitCode==5&&AnalysisOutcome.resolve(Collections.singletonList(new Diagnostic("x","a",Confidence.PARTIAL,"x","x")),false,true).exitCode==3,"outcome precedence, not full-scope CLI proof");
            Path bounded=Files.createDirectory(temp.resolve("limits"));
            write(bounded,"Mapper.xml","<mapper namespace=\"sample.Mapper\"><select id=\"large\">SELECT id FROM member WHERE status = 'PRIVATE_SQL_VALUE"+repeat("x",2050)+"'</select><select id=\"branches\">SELECT id FROM member <where>"+repeat("<if test=\"flag\">AND id = #{id}</if>",6)+"</where></select></mapper>");
            AnalysisPipeline.Result limited=AnalysisPipeline.analyze(new SourceScanner().scan(bounded),settings);
            check(limited.analysis.diagnostics.stream().anyMatch(d->d.code.equals("SQL_LENGTH_LIMIT")&&d.path.equals("Mapper.xml")),"XML length limit global diagnostic");
            check(limited.analysis.diagnostics.stream().anyMatch(d->d.code.equals("SQL_DYNAMIC_PATH_LIMIT")&&d.path.equals("Mapper.xml")),"XML branch limit global diagnostic");
            check(limited.analysis.rows.stream().noneMatch(row->row.get("SQL").contains("PRIVATE_SQL_VALUE")),"limited SQL raw literal not exposed");
            Path empty=Files.createDirectory(temp.resolve("empty"));AnalysisPipeline.Result noInput=AnalysisPipeline.analyze(new SourceScanner().scan(empty),settings);check(noInput.analysis.diagnostics.stream().anyMatch(d->d.code.equals("NO_ANALYZABLE_INPUT")),"empty scope not reported as verified");
        }finally{try(java.util.stream.Stream<Path> paths=Files.walk(temp)){for(Path p:paths.sorted(Comparator.reverseOrder()).toArray(Path[]::new))Files.deleteIfExists(p);}}
        System.out.println("Core semantic engine checks: "+checks+" passed");
    }
}

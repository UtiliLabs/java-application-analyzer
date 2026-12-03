package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.config.Settings;
import io.javaapplicationanalyzer.model.*;
import java.nio.file.*;
import java.util.*;

public final class SqlInputRuleScopeTest {
    private static int checks;
    private static final String IMPORTS="import org.springframework.web.bind.annotation.*;import org.apache.ibatis.annotations.*;import java.sql.Connection; ";
    private static void check(boolean ok,String message){if(!ok)throw new AssertionError(message);checks++;}
    private static RuleEvaluationFact counts(Path root,Settings settings,Integer expected,int evaluated,int unresolved,int disabled,int findings)throws Exception{
        RuleEvaluationFact result=EngineScopeTest.rule(EngineScopeTest.run(root,settings),SqlRuleCoverage.INPUT);
        String actual=result.expectedSites+"/"+result.evaluatedSites+"/"+result.unresolvedSites+"/"+result.disabledSites+"/"+result.findingIds.size();
        check(Objects.equals(result.expectedSites,expected),"expected "+expected+" actual "+actual);
        check(result.evaluatedSites==evaluated,"evaluated "+actual+" expected "+evaluated);
        check(result.unresolvedSites==unresolved,"unresolved "+actual+" expected "+unresolved);
        check(result.disabledSites==disabled,"disabled "+actual);
        check(result.findingIds.size()==findings,"findings "+actual);
        check(result.knownSites==evaluated+unresolved+disabled,"known site partition");
        check(result.coverage==(!settings.enabled(SqlRuleCoverage.INPUT)?RuleEvaluationFact.Coverage.DISABLED:expected!=null&&unresolved==0?RuleEvaluationFact.Coverage.COMPLETE:RuleEvaluationFact.Coverage.INCOMPLETE),"coverage "+result.coverage);
        return result;
    }
    public static void main(String[] args)throws Exception{
        Path root=Files.createTempDirectory("jaa-sql-input-rule-");
        try{
            EngineScopeTest.write(root,"Api.java",IMPORTS+"@RestController class Api {Connection db;String unknown;@GetMapping(\"/direct\") void a(@RequestParam String q)throws Exception{db.prepareStatement(q);db.prepareStatement(\"SELECT ID FROM MEMBER\");db.prepareStatement(unknown);}} ");
            counts(root,Settings.defaults(),3,2,1,0,1);
            EngineScopeTest.write(root,"Api.java",IMPORTS+"import java.sql.Statement; import java.sql.PreparedStatement; import java.sql.SQLException; "
                    +"@RestController class Api {Connection db; Statement provided; PreparedStatement bound; Statement open()throws Exception{return db.createStatement();}"
                    +"@GetMapping(\"/local\") void local(@RequestParam String q)throws Exception{Statement s=db.createStatement();s.executeQuery(\"SELECT ID FROM MEMBER WHERE NAME = \"+q);}"
                    +"@GetMapping(\"/chain\") void chain(@RequestParam String q)throws Exception{db.createStatement().executeQuery(\"SELECT ID FROM MEMBER WHERE NAME = \"+q);}"
                    +"@GetMapping(\"/return\") void fromMethod(@RequestParam String q)throws Exception{open().executeQuery(\"SELECT ID FROM MEMBER WHERE NAME = \"+q);}"
                    +"@GetMapping(\"/field\") void fromField()throws Exception{Statement alias=provided;String sql=\"SELECT ID FROM MEMBER\";alias.executeQuery(sql);}"
                    +"@GetMapping(\"/assigned-this\") void assignThis(@RequestParam String q)throws Exception{this.provided=db.createStatement();this.provided.executeQuery(\"SELECT ID FROM MEMBER WHERE NAME = \"+q);}"
                    +"@GetMapping(\"/assigned-bare\") void assignBare(@RequestParam String q)throws Exception{provided=db.createStatement();provided.executeQuery(\"SELECT ID FROM MEMBER WHERE NAME = \"+q);}"
                    +"@GetMapping(\"/assigned-alias\") void assignAlias(@RequestParam String q)throws Exception{provided=db.createStatement();Statement alias=this.provided;alias.executeQuery(\"SELECT ID FROM MEMBER WHERE NAME = \"+q);}"
                    +"@GetMapping(\"/unknown-holder\") void unknownHolder(Holder h,@RequestParam String q)throws Exception{h.statement=db.createStatement();h.statement.executeQuery(\"SELECT ID FROM MEMBER WHERE NAME = \"+q);}"
                    +"@GetMapping(\"/caught\") void caught(@RequestParam String q)throws Exception{try{provided=db.createStatement();}catch(SQLException e){return;}provided.executeQuery(\"SELECT ID FROM MEMBER WHERE NAME = \"+q);}"
                    +"@GetMapping(\"/fixed\") void fixed()throws Exception{db.createStatement().executeQuery(\"SELECT ID FROM MEMBER\");}"
                    +"@GetMapping(\"/prepared\") void prepared(@RequestParam String q)throws Exception{PreparedStatement s=db.prepareStatement(\"SELECT ID FROM MEMBER WHERE NAME = ?\");s.setString(1,q);s.executeQuery();}"
                    +"@GetMapping(\"/prepared-field\") void preparedField(@RequestParam String q)throws Exception{this.bound=db.prepareStatement(\"SELECT ID FROM MEMBER WHERE NAME = ?\");PreparedStatement s=bound;s.setString(1,q);s.executeQuery();}"
                    +"@GetMapping(\"/null-holder\") void nullHolder(@RequestParam String q)throws Exception{Holder h=null;h.statement=db.createStatement();provided.executeQuery(\"SELECT ID FROM MEMBER WHERE NAME = \"+q);}"
                    +"@GetMapping(\"/proc\") void call()throws Exception{db.prepareCall(\"{call list_members()}\").execute();}"
                    +"@GetMapping(\"/unresolved\") void unknown(Fake f){f.createStatement().executeQuery(\"SELECT ID FROM MEMBER\");}"
                    +"} class Holder{Statement statement;} class Fake {Fake createStatement(){return this;}void executeQuery(String q){}}");
            AnalysisSnapshot jdbc=EngineScopeTest.run(root,Settings.defaults());
            Map<String,JavaSourceAnalyzer.Row> routes=new HashMap<>();
            for(JavaSourceAnalyzer.Row row:jdbc.projectRows())if(row.get("ROW_TYPE").equals("API"))routes.put(row.get("PATH"),row);
            for(String route:Arrays.asList("/local","/chain","/return","/assigned-this","/assigned-bare","/assigned-alias","/unknown-holder","/caught")){
                JavaSourceAnalyzer.Row row=routes.get(route);
                check("Y".equals(row.get("DB_USED"))&&row.get("SQL").contains("Statement.executeQuery")
                        &&row.get("ISSUES").contains("SQL_INPUT"),"equivalent JDBC statement and request-origin risk "+route);
                check(row.flowFacts.stream().anyMatch(flow->"q".equals(flow.source)&&flow.destination.contains("Statement.executeQuery")),
                        "request flow reaches the actual SQL input candidate "+route);
            }
            for(String route:Arrays.asList("/field","/fixed","/prepared","/prepared-field","/proc")){
                JavaSourceAnalyzer.Row row=routes.get(route);
                check("Y".equals(row.get("DB_USED"))&&!row.get("SQL").isEmpty()&&!row.get("ISSUES").contains("SQL_INPUT"),
                        "fixed JDBC SQL preserves prepared binding distinction "+route);
            }
            check(!"Y".equals(routes.get("/null-holder").get("DB_USED"))&&routes.get("/null-holder").get("SQL").isEmpty(),
                    "known null receiver throws before the subsequent JDBC consumer");
            check(!"Y".equals(routes.get("/unresolved").get("DB_USED")),"same-name non-JDBC receiver excluded");
            String mapper="interface Mapper {void raw(@Param(\"order\") String s);@Select(\"SELECT ID FROM MEMBER ORDER BY ${order}\") void anno(@Param(\"order\") String s);void bound(@Param(\"order\") String s);void unused(@Param(\"order\") String s);} ";
            String api="@RestController class Api {Mapper mapper;@GetMapping(\"/raw\") void a(@RequestParam String order){mapper.raw(order);mapper.anno(order);mapper.bound(order);}@GetMapping(\"/fixed\") void b(@RequestParam String order){mapper.raw(\"fixed\");}} ";
            EngineScopeTest.write(root,"Api.java",IMPORTS+mapper+api);
            EngineScopeTest.write(root,"Mapper.xml","<mapper namespace='Mapper'><select id='raw'>SELECT ID FROM MEMBER ORDER BY ${order}</select><select id='bound'>SELECT ID FROM MEMBER WHERE NAME = #{order}</select><select id='unused'>SELECT ID FROM MEMBER ORDER BY ${order}</select></mapper>");
            counts(root,Settings.defaults(),4,3,1,0,2);
            EngineScopeTest.write(root,"Api.java",IMPORTS+mapper+api+"@RestController class Unknown {Mapper mapper;String value;@GetMapping(\"/unknown\") void c(@RequestParam String order){mapper.raw(value);}} ");
            counts(root,Settings.defaults(),4,2,2,0,2);
            EngineScopeTest.write(root,"Api.java",IMPORTS+mapper+api+"@RestController class Branch {Mapper mapper;String value;@GetMapping(\"/branch\") void c(@RequestParam String order,@RequestParam boolean flag){String selected;if(flag)selected=order;else selected=value;mapper.raw(selected);}} ");
            counts(root,Settings.defaults(),4,2,2,0,3);
            EngineScopeTest.write(root,"Api.java",IMPORTS+mapper+api);
            EngineScopeTest.write(root,"Complex.xml","<mapper namespace='Mapper'><select id='complex'>SELECT ID FROM MEMBER ORDER BY ${order.toString()}</select></mapper>");
            counts(root,Settings.defaults(),5,3,2,0,2);
            Files.delete(root.resolve("Complex.xml"));
            EngineScopeTest.write(root,"Duplicate.xml","<mapper namespace='Mapper'><select id='raw'>SELECT ID FROM MEMBER ORDER BY ${order}</select></mapper>");
            counts(root,Settings.defaults(),5,2,3,0,1);
            Files.delete(root.resolve("Duplicate.xml"));
            EngineScopeTest.write(root,"Bad.xml","<mapper namespace='Mapper'><select id='broken'>");
            counts(root,Settings.defaults(),null,3,1,0,2);
            Files.delete(root.resolve("Bad.xml"));
            EngineScopeTest.write(root,"jaa.yml","security:\n  disabledRules: [SQL_INPUT]\n");
            counts(root,Settings.load(root,Collections.emptyMap()),4,0,0,4,0);
            Files.delete(root.resolve("jaa.yml"));Files.delete(root.resolve("Mapper.xml"));
            EngineScopeTest.write(root,"Api.java","class Empty {}");counts(root,Settings.defaults(),0,0,0,0,0);
            System.out.println("SQL input rule scope checks: "+checks+" passed");
        }finally{try(java.util.stream.Stream<Path> walk=Files.walk(root)){for(Path p:walk.sorted(Comparator.reverseOrder()).toArray(Path[]::new))Files.deleteIfExists(p);}}
    }
}

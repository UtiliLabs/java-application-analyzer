package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.config.Settings;
import io.javaapplicationanalyzer.model.*;
import java.nio.file.*;
import java.util.*;

public final class ObjectAccessRuleScopeTest {
    private static int checks;
    private static final String IMPORTS="import org.springframework.web.bind.annotation.*;import org.apache.ibatis.annotations.*; ";
    private static void check(boolean ok,String message){if(!ok)throw new AssertionError(message);checks++;}
    private static void counts(Path root,Settings settings,Integer expected,int evaluated,int unresolved,int disabled,int findings)throws Exception{
        RuleEvaluationFact result=EngineScopeTest.rule(EngineScopeTest.run(root,settings),ObjectAccessRuleCoverage.RULE);
        String actual=result.expectedSites+"/"+result.evaluatedSites+"/"+result.unresolvedSites+"/"+result.disabledSites+"/"+result.findingIds.size();
        check(Objects.equals(result.expectedSites,expected),"expected "+expected+" actual "+actual);
        check(result.evaluatedSites==evaluated,"evaluated "+actual+" expected "+evaluated);
        check(result.unresolvedSites==unresolved,"unresolved "+actual+" expected "+unresolved);
        check(result.disabledSites==disabled,"disabled "+actual);
        check(result.findingIds.size()==findings,"findings "+actual);
        check(result.knownSites==evaluated+unresolved+disabled,"known site partition");
        check(result.coverage==(!settings.enabled(ObjectAccessRuleCoverage.RULE)?RuleEvaluationFact.Coverage.DISABLED:expected!=null&&unresolved==0?RuleEvaluationFact.Coverage.COMPLETE:RuleEvaluationFact.Coverage.INCOMPLETE),"coverage "+result.coverage);
    }
    public static void main(String[] args)throws Exception{
        Path root=Files.createTempDirectory("jaa-object-access-rule-");
        try{
            String mapper="interface Mapper {void read(@Param(\"id\") String id);void other(@Param(\"name\") String n);void unknown(@Param(\"id\") String id);} ";
            String api="@RestController class Api {Mapper mapper;@GetMapping(\"/read/{id}\") void read(@PathVariable String id){mapper.read(id);}@GetMapping(\"/other\") void other(@RequestParam String memberId){mapper.other(memberId);}@GetMapping(\"/empty\") void empty(@RequestParam String user_id){}@GetMapping(\"/noid\") void noid(@RequestParam String name){mapper.read(name);}} ";
            EngineScopeTest.write(root,"Api.java",IMPORTS+mapper+api);
            EngineScopeTest.write(root,"Mapper.xml","<mapper namespace='Mapper'><select id='read'>SELECT ID FROM MEMBER WHERE ID = #{id}</select><select id='other'>SELECT ID FROM MEMBER WHERE NAME = #{name}</select></mapper>");
            counts(root,Settings.defaults(),3,3,0,0,2);
            EngineScopeTest.write(root,"Api.java",IMPORTS+mapper+api+"@RestController class Unknown {Mapper mapper;@GetMapping(\"/unknown\") void a(@RequestParam String id){mapper.unknown(id);}} ");
            counts(root,Settings.defaults(),4,3,1,0,2);
            EngineScopeTest.write(root,"Api.java",IMPORTS+mapper+api);
            EngineScopeTest.write(root,"Duplicate.xml","<mapper namespace='Mapper'><select id='read'>SELECT ID FROM MEMBER WHERE ID = #{id}</select></mapper>");
            counts(root,Settings.defaults(),3,2,1,0,1);
            Files.delete(root.resolve("Duplicate.xml"));
            EngineScopeTest.write(root,"Mapper.xml","<mapper namespace='Mapper'><select id='read'>SELECT ID FROM MEMBER WHERE ID = #{id}</select><select id='other'>SELECT ${column} FROM MEMBER</select></mapper>");
            counts(root,Settings.defaults(),3,2,1,0,1);
            EngineScopeTest.write(root,"Api.java",IMPORTS+mapper+api+"@RestController class Unvisited {@GetMapping(\"/bad\") void a(@RequestParam(name=UNKNOWN) String id){}} ");
            counts(root,Settings.defaults(),4,2,2,0,1);
            EngineScopeTest.write(root,"Api.java",IMPORTS+mapper+api);
            EngineScopeTest.write(root,"jaa.yml","security:\n  disabledRules: [API_OBJECT_ACCESS]\n");
            counts(root,Settings.load(root,Collections.emptyMap()),3,0,0,3,0);
            Files.delete(root.resolve("jaa.yml"));Files.delete(root.resolve("Mapper.xml"));
            EngineScopeTest.write(root,"Api.java","class Empty {}");counts(root,Settings.defaults(),0,0,0,0,0);
            AnalysisSnapshot empty=EngineScopeTest.run(root,Settings.defaults());
            java.util.List<RuleEvaluationFact> all=empty.projectRows().stream().filter(r->r.get("ENTRY_ID").equals("PROJECT")).findFirst().get().ruleEvaluations;
            check(all.size()==42&&SecurityRules.exists("API_AUTH_MISSING")&&all.stream().anyMatch(evaluation->evaluation.ruleId.equals("RATE_LIMIT")),"all approved rules are registered: "+all.size());
            for(RuleEvaluationFact evaluation:all)check(evaluation.expectedSites!=null&&evaluation.expectedSites==0,"independent empty declaration scope: "+evaluation.ruleId+" / "+evaluation.expectedSites);
            EngineScopeTest.write(root,"Api.java","import java.sql.*; import org.springframework.web.bind.annotation.*;"
                    +"@RestController class Api{Connection db;@GetMapping(\"/prepared-id\") void get(@RequestParam long accountId)throws SQLException{"
                    +"PreparedStatement q=db.prepareStatement(\"SELECT NAME FROM ACCOUNT WHERE ID = ?\");"
                    +"PreparedStatement alias=q;alias.setLong(1,accountId);alias.executeQuery();}}");
            JavaSourceAnalyzer.Row positional=EngineScopeTest.run(root,Settings.defaults()).projectRows().stream()
                    .filter(row->row.get("PATH").equals("/prepared-id")).findFirst().get();
            check(positional.get("ISSUES").contains("API_OBJECT_ACCESS")&&!positional.get("ISSUES").contains("SQL_INPUT"),
                    "prepared statement alias connects the identifier to a condition without treating a value as SQL text");
            check(positional.jdbcArguments.stream().anyMatch(argument->argument.path.equals("accountId")&&argument.position==1),
                    "actual evaluated request argument is retained in the first JDBC slot");
            EngineScopeTest.write(root,"Api.java",IMPORTS+"import java.sql.*; import org.springframework.jdbc.core.JdbcTemplate; "
                    +"import org.springframework.web.client.RestTemplate; @RestController class Api {JdbcTemplate jdbc; Mapper mapper; Connection db; RestTemplate client;"
                    +"@GetMapping(\"/named\") Object named(@RequestParam(\"userId\") long key){return jdbc.queryForList(\"SELECT name FROM customer WHERE id=?\",key);}"
                    +"@GetMapping(\"/renamed\") Object renamed(@RequestParam(\"key\") long userId){return jdbc.queryForList(\"SELECT name FROM customer WHERE id=?\",userId);}"
                    +"@GetMapping(\"/mapper-positive\") Object mapped(@RequestParam long userId){return mapper.read(userId);}"
                    +"@GetMapping(\"/mapper-constant\") Object fixed(@RequestParam long userId){return mapper.read(1L);}"
                    +"@GetMapping(\"/mapper-delete\") int remove(@RequestParam long userId){return mapper.delete(userId);}"
                    +"@GetMapping(\"/mapper-renamed\") Object alias(@RequestParam(\"userId\") long key){return helper(key);}"
                    +"private Object helper(long input){return mapper.read(input);}"
                    +"@PostMapping(\"/delete\") int del(@RequestParam long id){return jdbc.update(\"DELETE FROM customer WHERE id=?\",id);}"
                    +"@GetMapping(\"/star\") Object star(@RequestParam long id){return jdbc.queryForList(\"SELECT * FROM customer WHERE id=?\",id);}"
                    +"@PostMapping(\"/dead\") void dead(@RequestParam long id){if(false){helper(id);del(id);client.getForObject(\"https://example.invalid/read\",String.class);}}"
                    +"@PostMapping(\"/prepare-only\") void prepare(@RequestParam long id)throws SQLException{PreparedStatement ps=db.prepareStatement(\"DELETE FROM customer WHERE id=?\");ps.setLong(1,id);ps.close();}"
                    +"@PostMapping(\"/reuse\") void reuse(@RequestParam long id)throws SQLException{PreparedStatement ps=db.prepareStatement(\"DELETE FROM customer WHERE id=?\");ps.setLong(1,id);ps.executeUpdate();ps.setLong(1,5L);ps.executeUpdate();}"
                    +"@GetMapping(\"/short\") boolean skip(@RequestParam long id){return false && del(id)>0;}"
                    +"@GetMapping(\"/exception\") void early(@RequestParam long id){try{throw new IllegalStateException();}finally{if(false)del(id);}}"
                    +"@PostMapping(\"/branch\") void branch(@RequestParam long id,@RequestParam boolean active){if(active)del(id);}"
                    +"} interface Mapper {Object read(@Param(\"userId\") long key);int delete(@Param(\"userId\") long key);}");
            EngineScopeTest.write(root,"Mapper.xml","<mapper namespace='Mapper'>"
                    +"<select id='read'>SELECT name FROM customer WHERE id=#{userId}</select>"
                    +"<delete id='delete'>DELETE FROM customer WHERE id=#{userId}</delete></mapper>");
            EngineScopeTest.write(root,"schema.sql","CREATE TABLE customer (id BIGINT PRIMARY KEY, phone VARCHAR(32));"
                    +"CREATE TABLE orders (id BIGINT PRIMARY KEY, customer_id BIGINT);");
            Map<String,JavaSourceAnalyzer.Row> routes=new HashMap<>();
            for(JavaSourceAnalyzer.Row row:EngineScopeTest.run(root,Settings.defaults()).projectRows())
                if(row.get("ROW_TYPE").equals("API"))routes.put(row.get("PATH"),row);
            for(String path:Arrays.asList("/named","/renamed","/mapper-positive","/mapper-delete","/mapper-renamed","/delete","/star"))
                check(routes.get(path).get("ISSUES").contains("API_OBJECT_ACCESS"),"executed identifier reaches an SQL predicate "+path);
            check(!routes.get("/mapper-constant").get("ISSUES").contains("API_OBJECT_ACCESS"),"constant has no request field identity");
            check(routes.get("/star").get("DB_MAPPING").contains("customer.id")||routes.get("/star").get("DB_MAPPING").contains("CUSTOMER.ID"),
                    "partial projection preserves an independently bound predicate");
            for(String path:Arrays.asList("/dead","/prepare-only","/short","/exception"))
                check(!routes.get(path).get("DB_USED").equals("Y")&&routes.get(path).get("DB_TABLES").isEmpty()
                        &&routes.get(path).get("EXTERNAL").isEmpty(),"no consumed SQL or external call "+path);
            check(routes.get("/branch").get("DB_USED").equals("Y"),"reachable internal branch retains its SQL consumer");
            check(routes.get("/reuse").sqlCalls.values().stream().filter(call->call.phase==SqlCallFact.Phase.CONSUME).count()==2
                    &&routes.get("/reuse").jdbcArguments.size()==1,"re-execution consumes the same statement and a later constant clears the request origin");
            check(routes.get("/prepare-only").sqlCalls.values().stream().anyMatch(call->call.phase==SqlCallFact.Phase.BIND)
                    &&routes.get("/prepare-only").sqlCalls.values().stream().noneMatch(call->call.phase==SqlCallFact.Phase.CONSUME),
                    "binding without a consumer remains separately inspectable");
            System.out.println("Object access rule scope checks: "+checks+" passed");
        }finally{try(java.util.stream.Stream<Path> walk=Files.walk(root)){for(Path p:walk.sorted(Comparator.reverseOrder()).toArray(Path[]::new))Files.deleteIfExists(p);}}
    }
}

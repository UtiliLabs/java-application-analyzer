package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.config.Settings;
import io.javaapplicationanalyzer.model.*;
import java.util.*;
import java.nio.file.*;

/** Target IDs/counts are independent of SQL values, parse success and rule enablement. */
public final class SqlRuleScopeTest {
    private static int checks;
    private static void check(boolean ok,String why){if(!ok)throw new AssertionError(why);checks++;}
    private static void counts(AnalysisSnapshot snap,String rule,Integer expected,int evaluated,int unresolved,int disabled,int findings){
        RuleEvaluationFact r=EngineScopeTest.rule(snap,rule);
        check(Objects.equals(r.expectedSites,expected),rule+" expected "+expected+" actual "+r.expectedSites);
        check(r.evaluatedSites==evaluated&&r.unresolvedSites==unresolved&&r.disabledSites==disabled,rule+" states: "+r.evaluatedSites+"/"+r.unresolvedSites+"/"+r.disabledSites);
        check(r.knownSites==evaluated+unresolved+disabled,rule+" known sites");
        check(r.findingIds.size()==findings,rule+" findings: "+r.findingIds.size());
        check(r.coverage==(disabled>0?RuleEvaluationFact.Coverage.DISABLED:expected!=null&&unresolved==0?RuleEvaluationFact.Coverage.COMPLETE:RuleEvaluationFact.Coverage.INCOMPLETE),rule+" coverage: "+r.coverage);
    }
    public static void main(String[] args)throws Exception{
        Path root=Files.createTempDirectory("jaa-sql-rule-");
        try{
            Settings defaults=Settings.defaults();String imports="import org.apache.ibatis.annotations.*;import java.sql.Connection;";
            String source=imports+"interface Mapper{@Select(\"SELECT ID FROM MEMBER WHERE ID = #{id}\") int safe(int id); @Update(\"UPDATE MEMBER SET NAME = #{name}\") void change(String name); @SelectProvider(type=Provider.class,method=\"sql\") int dynamic();} class Provider{String sql(){return \"SELECT ID FROM MEMBER\";}} class Jdbc{void read(Connection c){c.prepareStatement(\"SELECT ID FROM MEMBER\");}}";
            EngineScopeTest.write(root,"Mapper.java",source);
            EngineScopeTest.write(root,"Mapper.xml","<mapper namespace='Mapper'><select id='xml'>SELECT ID FROM MEMBER WHERE ID = #{id}</select><delete id='all'>DELETE FROM MEMBER</delete><update id='conditional'>UPDATE MEMBER SET NAME = #{name}<where><if test='id != null'>ID = #{id}</if></where></update><select id='raw'>SELECT ${column} FROM MEMBER</select><select id='missing'><include refid='missing'/></select></mapper>");
            AnalysisSnapshot snap=EngineScopeTest.run(root,defaults);
            counts(snap,"SQL_DYNAMIC",8,6,2,0,1);
            counts(snap,"SQL_UNBOUNDED",9,6,3,0,3);
            List<String> ids=EngineScopeTest.rule(snap,"SQL_UNBOUNDED").siteIds;
            EngineScopeTest.write(root,"Mapper.xml","<mapper namespace='Mapper'><select id='xml'>SELECT ID FROM MEMBER WHERE ID = #{other}</select><delete id='all'>DELETE FROM MEMBER WHERE ID = #{id}</delete><update id='conditional'>UPDATE MEMBER SET NAME = #{name}<where><if test='id != null'>ID = #{id}</if></where></update><select id='raw'>SELECT ID FROM MEMBER</select><select id='missing'>SELECT ID FROM MEMBER</select></mapper>");
            snap=EngineScopeTest.run(root,defaults);
            counts(snap,"SQL_DYNAMIC",8,7,1,0,0);counts(snap,"SQL_UNBOUNDED",9,8,1,0,2);
            check(ids.equals(EngineScopeTest.rule(snap,"SQL_UNBOUNDED").siteIds),"target IDs stable under SQL text changes");
            EngineScopeTest.write(root,"Mapper.java",imports+"interface Mapper{@Select(\"SELECT ID FROM MEMBER\") int safe();} class Jdbc{void read(Connection c){Runnable r=()->c.prepareStatement(\"DELETE FROM MEMBER\");}} ");
            snap=EngineScopeTest.run(root,defaults);check(EngineScopeTest.rule(snap,"SQL_UNBOUNDED").expectedSites==null,"skipped JDBC lambda blocks completeness");
            EngineScopeTest.write(root,"Mapper.java",imports+"interface Mapper{@Select(\"SELECT ID FROM MEMBER\") int safe();}");
            snap=EngineScopeTest.run(root,defaults);counts(snap,"SQL_DYNAMIC",6,6,0,0,0);counts(snap,"SQL_UNBOUNDED",6,6,0,0,1);
            EngineScopeTest.write(root,"Bad.xml","<mapper namespace='Mapper'><select id='broken'>");
            snap=EngineScopeTest.run(root,defaults);check(EngineScopeTest.rule(snap,"SQL_DYNAMIC").expectedSites==null&&EngineScopeTest.rule(snap,"SQL_UNBOUNDED").expectedSites==null,"malformed XML blocks denominator");
            Files.delete(root.resolve("Bad.xml"));
            EngineScopeTest.write(root,"jaa.yml","security:\n  disabledRules: [SQL_DYNAMIC, SQL_UNBOUNDED]\n");
            Settings disabled=Settings.load(root,Collections.emptyMap());snap=EngineScopeTest.run(root,disabled);
            counts(snap,"SQL_DYNAMIC",6,0,0,6,0);counts(snap,"SQL_UNBOUNDED",6,0,0,6,0);
            check(SqlTextSubstitution.fullyScanned("SELECT ${name}")&&!SqlTextSubstitution.fullyScanned("SELECT ${name"),"unterminated substitution unresolved");
            System.out.println("SQL rule scope checks: "+checks+" passed");
        }finally{try(java.util.stream.Stream<Path> walk=Files.walk(root)){for(Path p:walk.sorted(Comparator.reverseOrder()).toArray(Path[]::new))Files.deleteIfExists(p);}}
    }
}

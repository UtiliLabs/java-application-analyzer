package io.javaapplicationanalyzer.analysis;
import io.javaapplicationanalyzer.config.Settings;
import io.javaapplicationanalyzer.model.*;
import java.util.*;
import java.nio.file.*;

public final class CsrfRuleScopeTest {
    private static int checks;
    private static void check(boolean ok,String why){if(!ok)throw new AssertionError(why);checks++;}
    private static void counts(AnalysisSnapshot snap,Integer expected,int evaluated,int unresolved,int disabled,int findings){
        RuleEvaluationFact r=EngineScopeTest.rule(snap,"API_CSRF_DISABLED");
        check(Objects.equals(r.expectedSites,expected),"expected "+expected+" actual "+r.expectedSites);
        check(r.evaluatedSites==evaluated&&r.unresolvedSites==unresolved&&r.disabledSites==disabled,"states "+r.evaluatedSites+"/"+r.unresolvedSites+"/"+r.disabledSites);
        check(r.knownSites==evaluated+unresolved+disabled,"known sites");
        check(r.findingIds.size()==findings,"findings "+r.findingIds.size());
        check(r.coverage==(disabled>0?RuleEvaluationFact.Coverage.DISABLED:expected!=null&&unresolved==0?RuleEvaluationFact.Coverage.COMPLETE:RuleEvaluationFact.Coverage.INCOMPLETE),"coverage "+r.coverage);
    }
    public static void main(String[] args)throws Exception{
        Path root=Files.createTempDirectory("jaa-csrf-rule-");
        try{
            String imports="import org.springframework.context.annotation.Bean; import org.springframework.security.config.Customizer; import org.springframework.security.config.annotation.web.builders.HttpSecurity; import org.springframework.security.web.SecurityFilterChain;";
            String auth=".authorizeHttpRequests(a->a.anyRequest().authenticated()).build()";
            String prefix=imports+"class Config {";
            String direct="@Bean SecurityFilterChain a(HttpSecurity h){return h.csrf(c->c.disable())"+auth+";}";
            String defaults="@Bean SecurityFilterChain b(HttpSecurity h){return h.csrf(Customizer.withDefaults())"+auth+";}";
            String absent="@Bean SecurityFilterChain c(HttpSecurity h){return h"+auth+";}";
            String unresolved="@Bean SecurityFilterChain d(HttpSecurity h){return h.csrf(custom())"+auth+";}";
            EngineScopeTest.write(root,"Config.java",prefix+direct+defaults+absent+unresolved+"}");
            AnalysisSnapshot snap=EngineScopeTest.run(root,Settings.defaults());counts(snap,4,3,1,0,1);
            EngineScopeTest.write(root,"Config.java",prefix+direct+defaults+absent+"}");snap=EngineScopeTest.run(root,Settings.defaults());counts(snap,3,3,0,0,1);
            EngineScopeTest.write(root,"Config.java",prefix+direct+defaults+absent+"void helper(HttpSecurity h){h.csrf(c->c.disable());}}");
            snap=EngineScopeTest.run(root,Settings.defaults());counts(snap,null,3,0,0,1);
            EngineScopeTest.write(root,"Config.java",prefix+direct+defaults+absent+"} class Legacy extends org.springframework.security.config.annotation.web.configuration.WebSecurityConfigurerAdapter{}");
            snap=EngineScopeTest.run(root,Settings.defaults());counts(snap,null,3,0,0,1);
            EngineScopeTest.write(root,"Config.java",prefix+direct+defaults+absent+"}");
            EngineScopeTest.write(root,"jaa.yml","security:\n  disabledRules: [API_CSRF_DISABLED]\n");
            snap=EngineScopeTest.run(root,Settings.load(root,Collections.emptyMap()));counts(snap,3,0,0,3,0);
            System.out.println("CSRF rule scope checks: "+checks+" passed");
        }finally{try(java.util.stream.Stream<Path> walk=Files.walk(root)){for(Path p:walk.sorted(Comparator.reverseOrder()).toArray(Path[]::new))Files.deleteIfExists(p);}}
    }
}

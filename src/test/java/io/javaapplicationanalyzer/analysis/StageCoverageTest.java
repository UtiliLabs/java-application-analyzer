package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.config.Settings;
import io.javaapplicationanalyzer.discovery.SourceScanner;
import io.javaapplicationanalyzer.model.*;
import java.nio.file.*;
import java.nio.charset.StandardCharsets;
import java.util.*;

/** Independent producer coverage must not become complete merely because output counts agree. */
public final class StageCoverageTest {
    private static int checks;
    private static void check(boolean ok,String message){if(!ok)throw new AssertionError(message);checks++;}
    private static void entry(AnalysisCoverage.Entry actual,AnalysisCoverage.State state,Long expected,long observed,long unresolved){
        check(actual.state==state,"state "+actual.stage+": "+actual.state+" expected "+state);
        check(Objects.equals(actual.expected,expected),"expected "+actual.expected);
        check(actual.observed==observed,"observed "+actual.observed);
        check(actual.unresolved==unresolved,"unresolved "+actual.unresolved);
    }
    private static AnalysisCoverage.Entry stage(AnalysisSnapshot snapshot,AnalysisCoverage.Stage stage){return snapshot.ledger.stages.stream().filter(e->e.stage==stage).findFirst().get();}
    private static SymbolFact symbol(String id,SymbolFact.Kind kind){return new SymbolFact(id,"owner",kind,"","A.java",id,"m()","int","A.java:1",Confidence.CONFIRMED,Collections.emptyList());}
    private static BodyCoverageFact body(String id,BodyCoverageFact.State state){return new BodyCoverageFact(id,"A.java:1",state,BodyCoverageFact.State.RESOLVED);}
    public static void main(String[] args)throws Exception{
        Path root=Files.createTempDirectory("jaa-stage-proof-");
        try{
            Files.write(root.resolve("A.java"),"class A { int m(){return 1;} A(){} }".getBytes(StandardCharsets.UTF_8));
            Files.write(root.resolve("ignored.txt"),new byte[]{1});
            Files.createDirectories(root.resolve("build"));Files.write(root.resolve("build/Ignored.java"),new byte[]{1});
            Settings settings=Settings.defaults();
            Inventory input=new SourceScanner().scan(root,settings);
            entry(StageCoverage.discovery(input),AnalysisCoverage.State.COMPLETE,1L,1,0);
            check(input.discoveryProof.candidates.equals(Collections.singleton("A.java")),"configured candidate universe");
            try{input.discoveryProof.candidates.clear();throw new AssertionError("mutable discovery");}catch(UnsupportedOperationException expected){checks++;}
            entry(StageCoverage.discovery(new Inventory(input.files,input.diagnostics,input.excluded)),AnalysisCoverage.State.NOT_PROVEN,null,1,0);
            entry(StageCoverage.discovery(new Inventory(Collections.emptyList(),input.diagnostics,input.excluded,input.discoveryProof)),AnalysisCoverage.State.PARTIAL,1L,0,1);
            entry(StageCoverage.discovery(new Inventory(Arrays.asList(input.files.get(0),input.files.get(0)),input.diagnostics,input.excluded,input.discoveryProof)),AnalysisCoverage.State.PARTIAL,1L,2,1);
            SourceFile unexpected=new SourceFile(root.resolve("B.java"),"B.java","JAVA",0);
            entry(StageCoverage.discovery(new Inventory(Collections.singletonList(unexpected),input.diagnostics,input.excluded,input.discoveryProof)),AnalysisCoverage.State.PARTIAL,1L,1,2);
            entry(StageCoverage.discovery(new Inventory(input.files,input.diagnostics,input.excluded,new Inventory.DiscoveryProof(input.discoveryProof.candidates,false))),AnalysisCoverage.State.PARTIAL,null,1,0);
            AnalysisSnapshot snapshot=AnalysisPipeline.analyzeForPublication(input,settings,(s,c)->{});
            entry(stage(snapshot,AnalysisCoverage.Stage.DISCOVERY),AnalysisCoverage.State.COMPLETE,1L,1,0);
            entry(stage(snapshot,AnalysisCoverage.Stage.DECLARATION),AnalysisCoverage.State.COMPLETE,3L,3,0);
            DeclarationCensus census=new DeclarationCensus();
            census.enumerate("A.java",JavaAstParser.parse(input.files.get(0),settings.maxFileBytes,settings::decode).get(0).tree);
            entry(census.reconcile(snapshot.symbols,true),AnalysisCoverage.State.COMPLETE,3L,3,0);
            entry(census.reconcile(snapshot.symbols.subList(0,2),true),AnalysisCoverage.State.PARTIAL,3L,2,1);
            List<SymbolFact> duplicateSymbols=new ArrayList<>(snapshot.symbols);duplicateSymbols.add(snapshot.symbols.get(0));
            entry(census.reconcile(duplicateSymbols,true),AnalysisCoverage.State.PARTIAL,3L,4,1);
            entry(census.reconcile(snapshot.symbols,false),AnalysisCoverage.State.PARTIAL,null,3,0);
            entry(stage(snapshot,AnalysisCoverage.Stage.BODY),AnalysisCoverage.State.COMPLETE,2L,2,0);
            check(snapshot.outcome==AnalysisOutcome.COMPLETE&&snapshot.ledger.wholeScopeProof(),"closed scalar scope reconciled independently");
            entry(stage(snapshot,AnalysisCoverage.Stage.CONFIG),AnalysisCoverage.State.COMPLETE,0L,0,0);
            Path good=root.resolve("application.properties"),bad=root.resolve("other.yml"),duplicate=root.resolve("application-test.properties");
            Files.write(good,"debug=false\n".getBytes(StandardCharsets.UTF_8));
            Files.write(bad,"unknown: true\n".getBytes(StandardCharsets.UTF_8));
            Files.write(duplicate,"debug=true\ndebug=false\n".getBytes(StandardCharsets.UTF_8));
            Inventory withConfig=new SourceScanner().scan(root,settings);
            AnalysisSnapshot cfg=AnalysisPipeline.analyzeForPublication(withConfig,settings,(s,c)->{});
            entry(stage(cfg,AnalysisCoverage.Stage.CONFIG),AnalysisCoverage.State.PARTIAL,3L,2,2);
            entry(StageCoverage.configFiles(withConfig,Arrays.asList("application.properties","application.properties"),Collections.emptySet()),AnalysisCoverage.State.PARTIAL,3L,2,3);
            Files.delete(bad);Files.delete(duplicate);
            Inventory supported=new SourceScanner().scan(root,settings);
            entry(stage(AnalysisPipeline.analyzeForPublication(supported,settings,(s,c)->{}),AnalysisCoverage.Stage.CONFIG),AnalysisCoverage.State.NOT_PROVEN,1L,1,0);
            Files.write(good,new byte[]{(byte)0xc3,(byte)0x28});
            entry(stage(AnalysisPipeline.analyzeForPublication(new SourceScanner().scan(root,settings),settings,(s,c)->{}),AnalysisCoverage.Stage.CONFIG),AnalysisCoverage.State.PARTIAL,1L,0,1);
            Files.delete(good);
            List<SymbolFact> symbols=Arrays.asList(symbol("one",SymbolFact.Kind.METHOD),symbol("two",SymbolFact.Kind.CONSTRUCTOR),symbol("field",SymbolFact.Kind.FIELD));
            BodyCoverageFact one=body("one",BodyCoverageFact.State.RESOLVED),two=body("two",BodyCoverageFact.State.RESOLVED);
            entry(StageCoverage.bodies(symbols,Arrays.asList(one,two),true),AnalysisCoverage.State.NOT_PROVEN,2L,2,0);
            entry(StageCoverage.bodies(symbols,Collections.singletonList(one),true),AnalysisCoverage.State.PARTIAL,2L,1,1);
            entry(StageCoverage.bodies(symbols,Arrays.asList(one,one),true),AnalysisCoverage.State.PARTIAL,2L,2,2);
            entry(StageCoverage.bodies(symbols,Arrays.asList(one,body("field",BodyCoverageFact.State.RESOLVED)),true),AnalysisCoverage.State.PARTIAL,2L,2,2);
            entry(StageCoverage.bodies(symbols,Arrays.asList(one,body("two",BodyCoverageFact.State.UNRESOLVED)),true),AnalysisCoverage.State.PARTIAL,2L,2,1);
            entry(StageCoverage.bodies(symbols,Arrays.asList(one,new BodyCoverageFact("two","A.java:1",BodyCoverageFact.State.RESOLVED,BodyCoverageFact.State.UNRESOLVED)),true),AnalysisCoverage.State.PARTIAL,2L,2,1);
            entry(StageCoverage.bodies(symbols,Arrays.asList(one,two),false),AnalysisCoverage.State.PARTIAL,null,2,0);
            entry(StageCoverage.bodies(Arrays.asList(symbol("one",SymbolFact.Kind.METHOD),symbol("one",SymbolFact.Kind.METHOD)),Collections.singletonList(one),true),AnalysisCoverage.State.PARTIAL,1L,1,1);
            Files.write(root.resolve("Big.java"),new byte[1024]);
            Path config=root.resolve("jaa.yml");Files.write(config,"schemaVersion: 1\nanalysis:\n  maxFileBytes: 100\n".getBytes(StandardCharsets.UTF_8));
            Settings limited=Settings.load(root,Collections.emptyMap());Inventory oversized=new SourceScanner().scan(root,limited);
            check(oversized.discoveryProof.candidates.contains("Big.java"),"oversized file counted before admission");
            entry(StageCoverage.discovery(oversized),AnalysisCoverage.State.PARTIAL,3L,2,1);
            Files.delete(config);Files.delete(root.resolve("Big.java"));
            Files.write(root.resolve("Broken.java"),"class Broken {".getBytes(StandardCharsets.UTF_8));
            AnalysisSnapshot broken=AnalysisPipeline.analyzeForPublication(new SourceScanner().scan(root,settings),settings,(s,c)->{});
            check(stage(broken,AnalysisCoverage.Stage.BODY).expected==null,"no whole index denominator after parse failure");
            check(broken.outcome==AnalysisOutcome.PARTIAL,"parse failure still partial");
        }finally{try(java.util.stream.Stream<Path> walk=Files.walk(root)){for(Path p:walk.sorted(Comparator.reverseOrder()).toArray(Path[]::new))Files.deleteIfExists(p);}}
        System.out.println("Independent stage coverage checks: "+checks+" passed");
    }
}

package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.MethodExecutionEngine.Evidence;
import io.javaapplicationanalyzer.analysis.syntax.ParserAdapter;
import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;
import io.javaapplicationanalyzer.config.Settings;
import io.javaapplicationanalyzer.discovery.SourceScanner;
import io.javaapplicationanalyzer.model.*;
import java.io.IOException;
import java.nio.file.*;
import java.nio.charset.StandardCharsets;
import java.util.*;

/** Independent explicit call-site census, including sites outside published API rows. */
public final class CallSiteCoverageTest {
    private static int checks;
    private static void check(boolean ok,String reason){if(!ok)throw new AssertionError(reason);checks++;}
    private static AnalysisCoverage.Entry analyze(Path root,String source)throws Exception{
        return analyze(root,source,false);
    }
    private static AnalysisCoverage.Entry analyze(Path root,String source,boolean wholeScopeExpected)throws Exception{
        Files.write(root.resolve("A.java"),source.getBytes(StandardCharsets.UTF_8));
        Settings settings=Settings.defaults();
        AnalysisSnapshot snapshot=AnalysisPipeline.analyzeForPublication(new SourceScanner().scan(root,settings),settings,(s,c)->{});
        AnalysisCoverage.Entry call=snapshot.ledger.stages.stream().filter(e->e.stage==AnalysisCoverage.Stage.CALL).findFirst().get();
        check(snapshot.ledger.wholeScopeProof()==wholeScopeExpected,"closed static scope proof differs from expected");
        return call;
    }
    private static void entry(AnalysisCoverage.Entry e,AnalysisCoverage.State state,Long expected,long observed,long unresolved){
        String actual=e.state+" "+e.expected+" "+e.observed+" "+e.unresolved+" "+e.reason;
        check(e.state==state,"state: "+actual);check(Objects.equals(e.expected,expected),"expected: "+actual);
        check(e.observed==observed,"observed: "+actual);check(e.unresolved==unresolved,"unresolved: "+actual);
        check(e.unit.equals("explicitCallSites"),"unit: "+e.unit);
    }
    /** 명시 생성 지점도 실행 순서와 무관하게 독립 선언과 종료 근거를 대조한다. */
    private static void constructorExits()throws IOException{
        CompilationUnitTree unit=ParserAdapter.parse("class A { A(Object v){} A(String v){} static A m(){return new A(\"x\");} }");
        List<MethodTree> declarations=new ArrayList<>();
        List<NewClassTree> sites=new ArrayList<>();
        new TreeScanner<Void,Void>(){
            @Override public Void visitMethod(MethodTree method,Void unused){
                if(method.getReturnType()==null)declarations.add(method);
                return super.visitMethod(method,unused);
            }
            @Override public Void visitNewClass(NewClassTree site,Void unused){sites.add(site);return super.visitNewClass(site,unused);}
        }.scan(unit,null);
        NewClassTree site=sites.get(0);
        MethodTree expected=declarations.get(1);
        CallSiteCoverage coverage=new CallSiteCoverage();
        coverage.enumerate(site);
        coverage.observeExecution(site,expected,Evidence.BOUNDED);
        coverage.observeDeclaration(site,expected);
        entry(coverage.snapshot(true),AnalysisCoverage.State.NOT_PROVEN,1L,1,0);
        coverage.observeExecution(site,declarations.get(0),Evidence.BOUNDED);
        entry(coverage.snapshot(true),AnalysisCoverage.State.PARTIAL,1L,1,1);
        coverage.reset();
        coverage.enumerate(site);
        coverage.observeExecution(site,declarations.get(0),Evidence.BOUNDED);
        coverage.observeDeclaration(site,expected);
        entry(coverage.snapshot(true),AnalysisCoverage.State.PARTIAL,1L,1,1);
    }
    public static void main(String[] args)throws Exception{
        Path root=Files.createTempDirectory("jaa-call-census-");
        try{
            constructorExits();
            entry(analyze(root,"class A { int a(){return 1;} }",true),AnalysisCoverage.State.COMPLETE,0L,0,0);
            entry(analyze(root,"class A { int a(){return 1;} int b(){return a()+a();} }"),AnalysisCoverage.State.NOT_PROVEN,2L,2,0);
            entry(analyze(root,"class A { int a(){return 1;} int b(){return a()+unknown();} }"),AnalysisCoverage.State.PARTIAL,2L,2,1);
            entry(analyze(root,"class A { void save(String value){} void write(){save(unknown());} }"),
                    AnalysisCoverage.State.PARTIAL,2L,2,2);
            entry(analyze(root,"class A { A(){} A b(){return new A();} }",true),AnalysisCoverage.State.COMPLETE,1L,1,0);
            entry(analyze(root,"class A { int a(){return 1;} java.util.function.IntSupplier b(){return this::a;} }"),AnalysisCoverage.State.PARTIAL,1L,0,1);
            entry(analyze(root,"class A { int a(){return 1;} java.util.function.IntSupplier b(){return ()->a();} }"),AnalysisCoverage.State.PARTIAL,1L,0,1);
            entry(analyze(root,"class A { int a(){return 1;} int field=a(); int b(){return a();} }"),AnalysisCoverage.State.NOT_PROVEN,2L,2,0);
            entry(analyze(root,"class A { int a(){return 1;} int field; {field=a();} }"),AnalysisCoverage.State.NOT_PROVEN,1L,1,0);
            entry(analyze(root,"class A { int a(){return 1;} int field=missing(); int b(){return a();} }"),AnalysisCoverage.State.PARTIAL,2L,2,1);
            entry(analyze(root,"class A { static int a(){return 1;} static int field=a(); int b(){return a();} }"),AnalysisCoverage.State.PARTIAL,2L,1,1);
            entry(analyze(root,"class A { int a(){return 1;} int b(){return a();} class B { int c(){return 2;} int d(){return c();} } }"),AnalysisCoverage.State.PARTIAL,2L,1,1);
            entry(analyze(root,"class A { int a(){return 1;} int b(){return a();} static class B { int c(){return 2;} int d(){return c();} } }"),AnalysisCoverage.State.NOT_PROVEN,2L,2,0);
            entry(analyze(root,"class B { int f(){return 1;} } class A { int a(Object v){if(v instanceof B b && b.f()>0)return b.f();return 0;} }"),
                    AnalysisCoverage.State.NOT_PROVEN,2L,2,0);
            entry(analyze(root,"class B { int f(){return 1;} } class A { int a(Object v){if(!(v instanceof B b))return 0;var alias=b;return alias.f();} }"),
                    AnalysisCoverage.State.NOT_PROVEN,1L,1,0);
            entry(analyze(root,"class B { int f(){return 1;} } class A { int a(Object v){if(v instanceof B b){}return b.f();} }"),
                    AnalysisCoverage.State.PARTIAL,1L,1,1);
            entry(analyze(root,"class A { A b(){return new A();} }",true),AnalysisCoverage.State.COMPLETE,1L,1,0);
            entry(analyze(root,"class A { A b(){return new A(1);} }"),AnalysisCoverage.State.PARTIAL,1L,1,1);
            entry(analyze(root,"record Pair(int n,String s){} class A { Pair b(){return new Pair(1,\"x\");} }",true),AnalysisCoverage.State.COMPLETE,1L,1,0);
            entry(analyze(root,"record Pair(int n,String s){} class A { Pair b(){return new Pair(\"x\",1);} }"),AnalysisCoverage.State.PARTIAL,1L,1,1);
            entry(analyze(root,"record Box<T>(T item){} class A { String b(){var value=new Box<>(\"x\");return value.item();} }",true),
                    AnalysisCoverage.State.COMPLETE,2L,2,0);
            entry(analyze(root,"class Box<T extends Number>{Box(T item){}} class A { void b(){var value=new Box<>(\"x\");} }"),
                    AnalysisCoverage.State.PARTIAL,1L,1,1);
            entry(analyze(root,"class Box<T>{Box(T item){} Box(T item,String extra){}} class A { Box<CharSequence> b(){return new Box<>(\"x\");} }",true),
                    AnalysisCoverage.State.COMPLETE,1L,1,0);
            entry(analyze(root,"class Box<T>{Box(T item){} Box(T item,String extra){}} class A { void b(){var value=new Box<>(\"x\");} }",true),
                    AnalysisCoverage.State.COMPLETE,1L,1,0);
            entry(analyze(root,"class Box<T>{Box(T item,String a){} Box(T item,Integer a){}} class A { void b(){var value=new Box<>(\"x\",null);} }"),
                    AnalysisCoverage.State.PARTIAL,1L,1,1);
            entry(analyze(root,"class A { A(String x){} A(Integer x){} A b(){return new A(null);} }"),AnalysisCoverage.State.PARTIAL,1L,1,1);
            entry(analyze(root,"class A { A(){this(1);} A(int n){} }",true),AnalysisCoverage.State.COMPLETE,1L,1,0);
            entry(analyze(root,"class Parent { Parent(int n){} } class A extends Parent { A(){super(1);} }",true),AnalysisCoverage.State.COMPLETE,1L,1,0);
            entry(analyze(root,"class Parent {} class A extends Parent { A(){super();} }",true),AnalysisCoverage.State.COMPLETE,1L,1,0);
            entry(analyze(root,"class A { A(){} void m(){class A { A(){} } new A();} }"),AnalysisCoverage.State.PARTIAL,1L,1,1);
            entry(analyze(root,"class B {private B(){}} class A {B m(){return new B();}}"),AnalysisCoverage.State.PARTIAL,1L,1,1);
            // Typed variable arity, including inherited declarations; no fixed-arity false proof.
            entry(analyze(root,"class A { void a(String... x){} void b(){a(\"x\");} }"),AnalysisCoverage.State.NOT_PROVEN,1L,1,0);
            entry(analyze(root,"class A { void a(String... x){} void b(){a();a(\"x\",\"y\");} }"),AnalysisCoverage.State.NOT_PROVEN,2L,2,0);
            entry(analyze(root,"class A { void a(int x){} void a(String... x){} void b(){a(\"x\");} }"),AnalysisCoverage.State.NOT_PROVEN,1L,1,0);
            entry(analyze(root,"class P { void a(String... x){} } class A extends P { void a(int x){} void b(){a(\"x\");} }"),AnalysisCoverage.State.NOT_PROVEN,1L,1,0);
            entry(analyze(root,"class A { void a(String... x){} void b(){a(true);} }"),AnalysisCoverage.State.PARTIAL,1L,1,1);
            entry(analyze(root,"class A { void a(int x){} void a(String x,int y,int... z){} void b(){a(1);} }"),AnalysisCoverage.State.NOT_PROVEN,1L,1,0);
            entry(analyze(root,"@interface Mark {String value();} class A { void a(@Mark(\"...\") String x){} void a(int x){} void b(){a(\"x\");} }"),AnalysisCoverage.State.NOT_PROVEN,1L,1,0);
            entry(analyze(root,"@interface Mark {String value();} class A { A(@Mark(\"...\") String x){} A b(){return new A(\"x\");} }"),AnalysisCoverage.State.COMPLETE,1L,1,0);
            entry(analyze(root,"class A { A(String... x){} A b(){return new A(\"x\");} }",true),AnalysisCoverage.State.COMPLETE,1L,1,0);
            entry(analyze(root,"class A { A(Object x){} A(int x){} A b(boolean flag,Integer other){return new A(flag?\"fixed\":other);} }",true),AnalysisCoverage.State.COMPLETE,1L,1,0);
            entry(analyze(root,"class A { A(Object x){} A(Double x){} A b(boolean flag){return new A(flag?1:2.0);} }",true),AnalysisCoverage.State.COMPLETE,1L,1,0);
            entry(analyze(root,"class A { A(byte x){} A(int x){} A b(boolean flag,byte x){return new A(flag?x:127);} }",true),AnalysisCoverage.State.COMPLETE,1L,1,0);
            entry(analyze(root,"class A { A(byte x){} A(int x){} A b(boolean flag,byte x){final int n=127;return new A(flag?x:n);} }",true),AnalysisCoverage.State.COMPLETE,1L,1,0);
            entry(analyze(root,"class A { A(byte x){} A(int x){} A b(boolean flag,byte x,final int n){return new A(flag?x:n);} }",true),AnalysisCoverage.State.COMPLETE,1L,1,0);
            entry(analyze(root,"class A { A(byte x){} A(int x){} A b(boolean flag,byte x,Integer n){return new A(flag?x:n);} }",true),AnalysisCoverage.State.COMPLETE,1L,1,0);
            entry(analyze(root,"class A { static final int LIMIT=127; A(byte x){} A(int x){} A b(boolean flag,byte x){return new A(flag?x:LIMIT);} }"),AnalysisCoverage.State.PARTIAL,1L,1,1);
            entry(analyze(root,"class A { A(int x){} A(long x){} A b(Integer x){return new A(x<<1L);} }",true),AnalysisCoverage.State.COMPLETE,1L,1,0);
            entry(analyze(root,"class A { A(int x){} A(long x){} A b(int x){return new A(x<<1.0);} }"),AnalysisCoverage.State.PARTIAL,1L,1,1);
            entry(analyze(root,"class A {"),AnalysisCoverage.State.PARTIAL,null,0,0);
        }finally{try(java.util.stream.Stream<Path> walk=Files.walk(root)){for(Path p:walk.sorted(Comparator.reverseOrder()).toArray(Path[]::new))Files.deleteIfExists(p);}}
        System.out.println("Independent call-site coverage checks: "+checks+" passed");
    }
}

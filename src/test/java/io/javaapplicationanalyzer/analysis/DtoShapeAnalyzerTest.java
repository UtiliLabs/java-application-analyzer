package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.DtoShapeAnalyzer.*;
import io.javaapplicationanalyzer.analysis.JavaDeclarationIndex.Type;
import io.javaapplicationanalyzer.config.Settings;
import io.javaapplicationanalyzer.model.*;
import io.javaapplicationanalyzer.discovery.SourceScanner;
import java.util.*;
import java.nio.file.*;
import java.nio.charset.StandardCharsets;

/** Tests the declaration and DTO producer without a row, API route or report. */
public final class DtoShapeAnalyzerTest {
    private static int checks;
    private static void check(boolean ok,String reason){if(!ok)throw new AssertionError(reason);checks++;}
    private static void immutable(Runnable r){try{r.run();throw new AssertionError("mutable model");}catch(UnsupportedOperationException expected){checks++;}}
    private static DtoUse use(DtoShapeAnalyzer analyzer,Type scope,String name){DtoUse result=analyzer.use(scope.u,name);check(result!=null,"type "+name);return result;}
    private static List<String> names(Shape shape){List<String> out=new ArrayList<>();for(DtoField field:shape.fields)out.add(field.wire);return out;}
    public static void main(String[] args)throws Exception{
        Path root=Files.createTempDirectory("jaa-dto-shape-");
        try{
            String source="package demo; import com.fasterxml.jackson.annotation.*; import java.util.List; "
                +"class Base<T>{ public T id; @JsonIgnore public String secret; @JsonProperty(access=JsonProperty.Access.WRITE_ONLY) public String write; } "
                +"class Child extends Base<Integer>{ @JsonProperty(value=\"renamed\",access=com.fasterxml.jackson.annotation.JsonProperty.Access.READ_ONLY) public String read; public List<String> list; } "
                +"@JsonIgnoreProperties(value=\"id\",allowGetters=true) class Filter extends Base<Integer>{ int page; } "
                +"class Conflict extends Base<Integer>{ @JsonProperty(\"id\") int other; } "
                +"class Missing extends Unknown{ int page; } class CycleA extends CycleB{ int a; } class CycleB extends CycleA{ int b; } "
                +"class Computed { public int getOther(){return 1;} int page; } class Dynamic { @JsonProperty(access=mode) int a; } "
                +"class Weird{ @JsonProperty(\"123456789\") int a; @JsonIgnore(false) int b; } class Empty{}";
            Files.write(root.resolve("A.java"),source.getBytes(StandardCharsets.UTF_8));
            Settings settings=Settings.defaults();Inventory inventory=new SourceScanner().scan(root,settings);ProjectStructure project=new ProjectStructure(settings);project.analyzeSemantic(inventory,new ArrayList<>());
            Set<String> known=new HashSet<>(Arrays.asList("com.fasterxml.jackson.annotation.JsonIgnore","com.fasterxml.jackson.annotation.JsonIgnoreProperties","com.fasterxml.jackson.annotation.JsonProperty","java.util.List"));
            JavaDeclarationIndex index=new JavaDeclarationIndex(project.visibility(),known);SourceFile file=inventory.files.get(0);index.add(file,JavaAstParser.parse(file,settings.maxFileBytes,settings::decode));index.seal();
            DeclaredTypeResolver types=new DeclaredTypeResolver(index);DtoShapeAnalyzer analyzer=new DtoShapeAnalyzer(index,types);Type scope=index.types().get(0);
            DtoUse child=use(analyzer,scope,"demo.Child");Shape request=analyzer.analyze(child,Direction.REQUEST),response=analyzer.analyze(child,Direction.RESPONSE);
            check(request.complete&&response.complete,"supported shapes");
            check(names(request).equals(Arrays.asList("id","write","list")),"request wires "+names(request));
            check(names(response).equals(Arrays.asList("id","renamed","list")),"response wires "+names(response));
            check(response.fields.get(0).use.owner.fq.equals("demo.Base"),"original inherited owner");
            check(response.fields.get(0).use.arguments.get("T").equals("java.lang.Integer"),"generic parent binding");
            immutable(()->request.fields.clear());immutable(()->request.diagnostics.clear());immutable(()->response.fields.get(0).use.arguments.clear());immutable(()->request.duplicateWires.add("x"));
            DtoUse filter=use(analyzer,scope,"demo.Filter");check(!names(analyzer.analyze(filter,Direction.REQUEST)).contains("id"),"direction exclusion");check(names(analyzer.analyze(filter,Direction.RESPONSE)).contains("id"),"allowGetters");
            Shape conflict=analyzer.analyze(use(analyzer,scope,"demo.Conflict"),Direction.REQUEST);check(conflict.duplicateWires.equals(Collections.singleton("id")),"duplicate wires centralized");
            for(String bad:Arrays.asList("Missing","CycleA","Computed","Dynamic","Weird")){Shape shape=analyzer.analyze(use(analyzer,scope,"demo."+bad),Direction.RESPONSE);check(!shape.complete,bad+" must remain unresolved");check(!shape.diagnostics.isEmpty(),bad+" evidence");}
            Shape empty=analyzer.analyze(use(analyzer,scope,"demo.Empty"),Direction.REQUEST);check(empty.complete&&empty.fields.isEmpty(),"empty supported declaration");
            check(analyzer.use(scope.u,"demo.Base")==null,"unbound generic rejected");check(analyzer.use(scope.u,"demo.Base<java.lang.Integer,java.lang.String>")==null,"arity mismatch rejected");
            check(types.resolve(scope.u,"List<String>[]",Collections.emptyMap(),0).equals("java.util.List<java.lang.String>[]"),"common generic resolver");
            check("java.util.List<?>".equals(types.resolve(scope.u,"List<?>",Collections.emptyMap(),0)),"unbounded wildcard retained in the declared type");
            check(types.resolve(scope.u,"List<? extends MissingType>",Collections.emptyMap(),0)==null,"unresolved wildcard bound rejected");
            check(types.resolve(scope.u,"MissingType",Collections.emptyMap(),0)==null,"unknown simple name rejected");
            check(types.resolve(scope.u,"String",Collections.emptyMap(),17)==null,"recursion budget");
            check(types.resolve(scope.u,"T",Collections.singletonMap("T","java.lang.Integer"),0).equals("java.lang.Integer"),"generic substitution");
            check(DeclaredTypeResolver.typeArguments("Map<String,List<Integer>>").equals(Arrays.asList("String","List<Integer>")),"nested type arguments");
            check(DeclaredTypeResolver.typeArguments("Map<String,List<Integer>")==null,"unbalanced generic");
        }finally{try(java.util.stream.Stream<Path> walk=Files.walk(root)){for(Path p:walk.sorted(Comparator.reverseOrder()).toArray(Path[]::new))Files.deleteIfExists(p);}}
        System.out.println("Independent DTO shape and type checks: "+checks+" passed");
    }
}

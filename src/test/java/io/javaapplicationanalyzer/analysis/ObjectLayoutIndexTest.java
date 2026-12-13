package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.JavaDeclarationIndex.Type;
import io.javaapplicationanalyzer.config.Settings;
import io.javaapplicationanalyzer.discovery.SourceScanner;
import io.javaapplicationanalyzer.model.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;

/** Independent declaration model test; no Row, report or flow context. */
public final class ObjectLayoutIndexTest {
    private static int checks;
    private static void check(boolean condition,String description){if(!condition)throw new AssertionError(description);checks++;}
    private static void immutable(Runnable mutation){try{mutation.run();throw new AssertionError("mutable layout");}catch(UnsupportedOperationException expected){checks++;}}
    public static void main(String[] args)throws Exception{
        Path root=Files.createTempDirectory("jaa-object-layout-");
        try{
            String source="package demo; class Plain{private String phone;int age;static int count=other();static int other(){return 1;}String getPhone(){return this.phone;}void setPhone(String v){this.phone=v;}String computed(){return phone+\"x\";}String privateGet(){return phone;}private String hidden(){return phone;}void setAge(int age){age=age;}void setAge(String v){} } "
                +"record Pair(String phone,int age){static final String LABEL=\"constant\";public int age(){return 2;}} class Child extends Plain{} class Init{String name=\"fixed\";{name=\"another\";}} class Generic<T>{T value;} class Other{Plain node;Other next;Plain p;String read(){return next.node.phone;} int count(){return next.node.count;} int age(){return next.node.age;}}";
            Files.write(root.resolve("A.java"),source.getBytes(StandardCharsets.UTF_8));
            Settings settings=Settings.defaults();Inventory inventory=new SourceScanner().scan(root,settings);
            ProjectStructure project=new ProjectStructure(settings);project.analyzeSemantic(inventory,new ArrayList<>());
            JavaDeclarationIndex declarations=new JavaDeclarationIndex(project.visibility(),Collections.emptySet());
            SourceFile file=inventory.files.get(0);declarations.add(file,JavaAstParser.parse(file,settings.maxFileBytes,settings::decode));declarations.seal();
            DeclaredTypeResolver declaredTypes=new DeclaredTypeResolver(declarations);
            InvocationResolver types=new InvocationResolver(declarations,declaredTypes,new ResolutionLimits(settings.maxCallDepth,settings.maxPathsPerEntry));
            types.bindHierarchy(new TypeHierarchy(declarations,new ResolutionLimits(settings.maxCallDepth,settings.maxPathsPerEntry)));ObjectLayoutIndex index=new ObjectLayoutIndex(declarations,types);
            Type scope=declarations.types().get(0);ObjectLayoutIndex.Layout plain=index.allocation(scope.u,"demo.Plain");
            check(plain!=null,"plain allocation");check(plain==index.allocation(scope.u,"demo.Plain"),"same immutable cached identity");
            check(plain.fields.keySet().equals(new LinkedHashSet<>(Arrays.asList("phone","age"))),"only instance slots");
            check(plain.unknownStaticInitializer,"static initialization unknown");
            check(plain.slot("phone").type.equals("String")||plain.slot("phone").type.equals("java.lang.String"),"typed field");
            check(plain.getter("getPhone").slot==plain.slot("phone"),"getter uses exact slot identity");
            check(plain.setter("setPhone").slot==plain.slot("phone"),"setter uses exact slot identity");
            check(plain.getter("computed")==null,"computed body not a direct accessor");
            check(plain.setter("setAge")==null,"overload and self-assignment not a setter proof");
            ObjectLayoutIndex.Layout other=index.resolve(scope.u,"demo.Other");
            check(!ObjectLayoutIndex.accessible(plain.owner,other.owner,plain.getter("hidden").method.getModifiers().getFlags()),"private method not accessible from another class");
            check(ObjectLayoutIndex.accessible(plain.owner,plain.owner,plain.getter("hidden").method.getModifiers().getFlags()),"own private method accessible");
            ObjectLayoutIndex.Layout pair=index.allocation(scope.u,"demo.Pair");check(pair!=null,"record allocation");
            check(pair.components.size()==2&&pair.components.get(0).name.equals("phone")&&pair.components.get(1).name.equals("age"),"parser-proven record component order");
            check(pair.components.stream().allMatch(s->s.declaration.isRecordComponent()),"actual header markers");
            check(pair.getter("phone").method==null&&pair.getter("phone").slot==pair.slot("phone"),"implicit record accessor");
            check(pair.getter("age")==null,"computed override does not fall back to implicit accessor");
            check(pair.slot("LABEL")==null,"static record field is not a component");
            ObjectLayoutIndex.Layout child=index.allocation(scope.u,"demo.Child");
            check(child!=null&&child.parent==plain&&child.slot("phone")==plain.slot("phone"),"child layout reuses the inherited slot identity");
            check(child.unknownStaticInitializer&&child==index.allocation(scope.u,"demo.Child"),"cached child layout inherits the unresolved static initializer");
            ObjectLayoutIndex.Layout initialization=index.allocation(scope.u,"demo.Init");
            check(initialization!=null&&initialization.initializationSupported&&initialization.slot("name")!=null,"literal field and instance initializer layout");
            ObjectLayoutIndex.Layout raw=index.resolve(scope.u,"demo.Generic");
            check(raw!=null&&!raw.allocationSupported&&index.allocation(scope.u,"demo.Generic")==null,"raw generic allocation rejected");
            check(raw==index.resolve(scope.u,"demo.Generic"),"negative raw layout cached");
            ObjectLayoutIndex.Layout concrete=index.allocation(scope.u,"demo.Generic<java.lang.String>");
            check(concrete!=null&&"java.lang.String".equals(concrete.slot("value").type),"binding determines the generic slot type");
            String captured=declaredTypes.captures.convert(types,scope,"demo.Generic<?>");
            String variable=DeclaredTypeResolver.typeArguments(captured).get(0);
            RuntimeTypeRelations relations=types.runtimeTypes();
            Map<String,RuntimeTypeRelations.CaptureWitness> witness=new HashMap<>();
            check(relations.capturedInput(scope.u,variable,scope.u,"java.lang.Integer",witness),"direct input can precede its witness");
            check(!relations.capturedInput(scope.u,captured,scope.u,"demo.Generic<java.lang.String>",witness),"later invariant witness rejects a conflicting direct input");
            check(relations.capturedInput(scope.u,captured,scope.u,"demo.Generic<java.lang.Integer>",witness),"failed check does not alter the witness");
            check(!relations.capturedInput(scope.u,captured,scope.u,"demo.Generic<java.lang.String>",witness),"one capture cannot witness two incompatible arguments");
            check(relations.assignment(scope.u,variable,scope.u,"java.lang.Integer")!=RuntimeTypeRelations.Relation.YES,"runtime witness does not change declaration conversion");
            io.javaapplicationanalyzer.analysis.syntax.Syntax.MemberSelectTree chain=(io.javaapplicationanalyzer.analysis.syntax.Syntax.MemberSelectTree)((io.javaapplicationanalyzer.analysis.syntax.Syntax.ReturnTree)other.owner.namedMethods("age").get(0).getBody().getStatements().get(0)).getExpression();
            Map<String,String> receiver=Collections.singletonMap("next","demo.Other");
            ObjectLayoutIndex.Slot selected=types.instanceField(other.owner,chain,receiver,n->false);
            check(selected!=null&&selected.declaration==plain.slot("age").declaration&&selected.key.equals(plain.slot("age").key),"field chain resolves exact declaration identity");
            check(types.instanceField(other.owner,chain,Collections.emptyMap(),n->false)==null,"unproven root cannot become type name");
            io.javaapplicationanalyzer.analysis.syntax.Syntax.MemberSelectTree denied=(io.javaapplicationanalyzer.analysis.syntax.Syntax.MemberSelectTree)((io.javaapplicationanalyzer.analysis.syntax.Syntax.ReturnTree)other.owner.namedMethods("read").get(0).getBody().getStatements().get(0)).getExpression();
            check(types.instanceField(other.owner,denied,receiver,n->false)==null,"inaccessible field rejected through chain");
            io.javaapplicationanalyzer.analysis.syntax.Syntax.MemberSelectTree stat=(io.javaapplicationanalyzer.analysis.syntax.Syntax.MemberSelectTree)((io.javaapplicationanalyzer.analysis.syntax.Syntax.ReturnTree)other.owner.namedMethods("count").get(0).getBody().getStatements().get(0)).getExpression();
            check(types.instanceField(other.owner,stat,receiver,n->false)==null,"static field rejected through chain");
            immutable(()->plain.fields.clear());immutable(()->plain.getters.clear());immutable(()->plain.setters.clear());immutable(()->pair.components.clear());
        }finally{try(java.util.stream.Stream<Path> walk=Files.walk(root)){for(Path p:walk.sorted(Comparator.reverseOrder()).toArray(Path[]::new))Files.deleteIfExists(p);}}
        System.out.println("Object layout index checks: "+checks+" passed");
    }
}

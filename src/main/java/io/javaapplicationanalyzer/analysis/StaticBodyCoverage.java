package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.JavaDeclarationIndex.Type;
import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;
import io.javaapplicationanalyzer.analysis.syntax.Syntax.Modifier;
import io.javaapplicationanalyzer.model.*;
import java.util.*;
import java.util.function.BiFunction;
import java.util.function.Predicate;

/** 독립 선언 목록을 공통 실행의 종료 근거와 대조한다. 본문의 값이나 경로를 별도로 해석하지 않는다. */
final class StaticBodyCoverage {
    private final Map<MethodTree,Type> targets=new LinkedHashMap<>();
    private final Map<MethodTree,Type> declarations=new LinkedHashMap<>();
    private final Set<Type> ownersWithKnownLayout=Collections.newSetFromMap(new IdentityHashMap<>());
    private final Set<MethodTree> admitted=Collections.newSetFromMap(new IdentityHashMap<>());
    private final Set<String> annotations=new TreeSet<>(),typeFiles=new HashSet<>();
    private final List<Type> initializers=new ArrayList<>();
    private boolean closed;

    StaticBodyCoverage(List<Type> types, InvocationResolver invocations,
            BiFunction<Type,MethodTree,MethodLexicalIndex> lexicalIndex,
            BiFunction<Type,MethodTree,Predicate<Tree>> resolvedCalls){
        Map<List<String>,Integer> owners=new HashMap<>();
        for(Type owner:types)owners.merge(Arrays.asList(owner.u.module,owner.u.file.scope.name(),owner.fq),1,Integer::sum);
        closed=!types.isEmpty();
        for(Type owner:types){
            if(Thread.currentThread().isInterrupted())throw new java.util.concurrent.CancellationException();
            String path=owner.u.file.relativePath;
            typeFiles.add(path);
            if(owner.fields.stream().anyMatch(f->f.getInitializer()!=null)||owner.c.getMembers().stream().anyMatch(BlockTree.class::isInstance))
                initializers.add(owner);
            if(!owner.c.getModifiers().getAnnotations().isEmpty()||owner.fields.stream().anyMatch(f->!f.getModifiers().getAnnotations().isEmpty()))
                annotations.add(path);
            boolean uniqueOwner=owners.get(Arrays.asList(owner.u.module,owner.u.file.scope.name(),owner.fq))==1;
            boolean ownerClosed=uniqueOwner&&closedOwner(owner,invocations);
            if(ownerClosed)ownersWithKnownLayout.add(owner);
            closed&=ownerClosed&&owner.u.tree.getImports().stream().allMatch(i->invocations.knownImport(owner,i));
            Set<String> signatures=new HashSet<>(),duplicates=new HashSet<>();
            for(MethodTree method:owner.methods){
                String signature=signature(owner,method);
                if(!signatures.add(signature))duplicates.add(signature);
            }
            for(MethodTree method:owner.methods){
                declarations.put(method,owner);
                if(!method.getModifiers().getAnnotations().isEmpty()
                        ||method.getParameters().stream().anyMatch(p->!p.getModifiers().getAnnotations().isEmpty()))annotations.add(path);
                if(!uniqueOwner||duplicates.contains(signature(owner,method))||!closedDeclaration(owner,method,invocations)){
                    closed=false;
                    continue;
                }
                admitted.add(method);
                if(method.getBody()==null){closed=false;continue;}
                try{
                    MethodLexicalIndex lexical=lexicalIndex.apply(owner,method);
                    if(new BodyInputs(owner,method,invocations,lexical,resolvedCalls.apply(owner,method)).valid())targets.put(method,owner);
                    else closed=false;
                }catch(MethodLexicalIndex.Limit limit){
                    // 정적 호출/흐름 수집기가 동일한 한도 근거를 남긴다.
                    closed=false;
                }
            }
        }
    }

    Map<MethodTree,Type> targets(){return Collections.unmodifiableMap(targets);}
    boolean closedScope(Predicate<MethodTree> completed,Predicate<Type> initialized){
        return closed&&annotations.isEmpty()&&targets.keySet().stream().allMatch(completed)&&ownersWithKnownLayout.stream().allMatch(initialized);
    }
    boolean knownLayout(Type type){return ownersWithKnownLayout.contains(type);}

    List<BodyCoverageFact> facts(Predicate<MethodTree> completed){
        List<BodyCoverageFact> result=new ArrayList<>();
        declarations.forEach((method,owner)->{
            String id=StableId.of("SYMBOL",DeclarationIdentity.method(owner.u.file.relativePath,owner.u.pkg,owner.localName,method));
            BodyCoverageFact.State body=method.getBody()==null?BodyCoverageFact.State.NOT_APPLICABLE:
                    completed.test(method)?BodyCoverageFact.State.RESOLVED:BodyCoverageFact.State.UNRESOLVED;
            result.add(new BodyCoverageFact(id,owner.u.loc(method),body,
                    admitted.contains(method)?BodyCoverageFact.State.RESOLVED:BodyCoverageFact.State.UNRESOLVED));
        });
        return Collections.unmodifiableList(result);
    }

    List<Diagnostic> diagnostics(Inventory inventory,List<Diagnostic> previous,Predicate<MethodTree> completed,Predicate<Type> initialized){
        Map<String,Integer> bodies=new TreeMap<>();
        declarations.forEach((method,owner)->{
            if(method.getBody()!=null&&(!admitted.contains(method)||!completed.test(method)))bodies.merge(owner.u.file.relativePath,1,Integer::sum);
        });
        List<Diagnostic> diagnostics=new ArrayList<>();
        bodies.forEach((path,count)->diagnostics.add(note("JAVA_FLOW_COVERAGE",path,"메서드/생성자 본문 "+count+"개에서 종료 또는 적용 범위 미확정")));
        for(String path:annotations)diagnostics.add(note("JAVA_FRAMEWORK_EFFECT_UNRESOLVED",path,"어노테이션의 런타임 바인딩·프레임워크 적용 효과 미확인"));
        Set<String> pendingInitializers=new TreeSet<>();
        for(Type type:initializers)if(!initialized.test(type))pendingInitializers.add(type.u.file.relativePath);
        for(String path:pendingInitializers)diagnostics.add(note("JAVA_INITIALIZER_COVERAGE",path,"필드 초기값 또는 초기화 블록의 종료 효과 미확인"));
        Set<String> diagnosed=new HashSet<>();
        for(Diagnostic d:previous)diagnosed.add(d.path);
        for(Diagnostic d:diagnostics)diagnosed.add(d.path);
        for(SourceFile file:inventory.files)if(file.kind.equals("JAVA")&&!typeFiles.contains(file.relativePath)&&diagnosed.add(file.relativePath))
            diagnostics.add(note("JAVA_UNIT_COVERAGE",file.relativePath,"타입 선언 없는 Java 단위; package/module 적용 의미 미확인"));
        return diagnostics;
    }

    private static Diagnostic note(String code,String path,String reason){
        return new Diagnostic(code,path,Confidence.PARTIAL,reason,"소스 선언 및 미지원 패턴을 수동 확인하세요.");
    }

    private static String signature(Type owner,MethodTree method){
        return DeclarationScope.of(owner.u.file.relativePath,owner.fq,method).methodSignature;
    }

    private static boolean closedOwner(Type owner,InvocationResolver invocations){
        ClassTree type=owner.c;
        if(type.getKind()!=Tree.Kind.CLASS&&type.getKind()!=Tree.Kind.RECORD&&type.getKind()!=Tree.Kind.INTERFACE)return false;
        if(!type.getPermitsClause().isEmpty()
                ||owner.localName.contains(".")
                ||type.getMembers().stream().anyMatch(x->!(x instanceof MethodTree)&&!(x instanceof VariableTree)&&!(x instanceof BlockTree)))
            return false;
        Map<String,String> bindings=invocations.declarationOwnerVariables(owner);
        for(VariableTree field:owner.fields){
            if(field.getType()==null
                    ||!invocations.knownType(owner,invocations.resolveType(owner,field.getType().toString(),bindings)))return false;
        }
        if(!EnumSet.of(Modifier.PUBLIC,Modifier.FINAL,Modifier.ABSTRACT,Modifier.STRICTFP).containsAll(type.getModifiers().getFlags()))return false;
        Tree parent=type.getExtendsClause();
        if(parent!=null&&!sourceParent(owner,parent,invocations,bindings))return false;
        if(verifier(owner))return owner.methods.stream().filter(m->m.getReturnType()!=null).count()==1;
        return type.getImplementsClause().stream().allMatch(contract->sourceParent(owner,contract,invocations,bindings));
    }
    private static boolean sourceParent(Type owner,Tree syntax,InvocationResolver invocations,Map<String,String> bindings){
        String type=invocations.resolveType(owner,syntax.toString(),bindings);
        return "java.lang.Object".equals(type)||type!=null&&invocations.uniqueType(owner,type)!=null;
    }

    private static boolean verifier(Type owner){
        List<? extends Tree> contracts=owner.c.getImplementsClause();
        return contracts.size()==1&&owner.u.resolve(contracts.get(0).toString()).equals("javax.net.ssl.HostnameVerifier");
    }

    private static boolean closedDeclaration(Type owner,MethodTree method,InvocationResolver invocations){
        Set<Modifier> flags=method.getModifiers().getFlags();
        if(method.getDefaultValue()!=null
                ||!EnumSet.of(Modifier.PUBLIC,Modifier.PROTECTED,Modifier.PRIVATE,Modifier.STATIC,Modifier.FINAL,Modifier.DEFAULT,Modifier.STRICTFP,Modifier.ABSTRACT).containsAll(flags)
                ||method.getReturnType()==null&&(flags.contains(Modifier.STATIC)||flags.contains(Modifier.FINAL))
                ||signature(owner,method).isEmpty())return false;
        Map<String,String> bindings=invocations.declarationVariables(owner,method);
        Set<String> names=new HashSet<>();
        for(VariableTree param:method.getParameters()){
            if(param.getType()==null
                    ||!EnumSet.of(Modifier.FINAL).containsAll(param.getModifiers().getFlags())||!names.add(param.getName())
                    ||!invocations.knownType(owner,invocations.resolveType(owner,param.getType().toString(),bindings))&&!verifier(owner))
                return false;
        }
        for(Tree exception:method.getThrows())
            if(!invocations.knownType(owner,invocations.resolveType(owner,exception.toString(),bindings)))return false;
        if(method.getReturnType()==null)return true;
        if(verifier(owner)){
            List<? extends VariableTree> params=method.getParameters();
            return method.getName().equals("verify")&&method.getReturnType().toString().equals("boolean")&&flags.contains(Modifier.PUBLIC)
                    &&!flags.contains(Modifier.STATIC)&&params.size()==2
                    &&"java.lang.String".equals(invocations.resolveType(owner,params.get(0).getType().toString(),bindings))
                    &&owner.u.resolve(params.get(1).getType().toString()).equals("javax.net.ssl.SSLSession");
        }
        String type=invocations.resolveType(owner,method.getReturnType().toString(),bindings);
        return "void".equals(type)||invocations.knownType(owner,type);
    }

    /** 공통 선언·변환 모델로 확인할 수 있는 입력과 호출 관계만 실행 대조 범위에 둔다. */
    private static final class BodyInputs extends TreeScanner<Void,Void> {
        private final Type owner;
        private final MethodTree method;
        private final InvocationResolver invocations;
        private final Map<String,String> bindings;
        private final MethodLexicalIndex lexical;
        private final Predicate<Tree> resolvedCall;
        private boolean valid=true;

        BodyInputs(Type owner,MethodTree method,InvocationResolver invocations,MethodLexicalIndex lexical,Predicate<Tree> resolvedCall){
            this.owner=owner;this.method=method;this.invocations=invocations;this.lexical=lexical;this.resolvedCall=resolvedCall;
            bindings=invocations.declarationVariables(owner,method);
        }

        boolean valid(){scan(method.getBody(),null);return valid;}
        @Override public Void scan(Tree node,Void unused){
            if(!valid||node==null)return null;
            if(node instanceof LambdaExpressionTree||node instanceof MemberReferenceTree||node instanceof ClassTree
                    ||(node instanceof MethodInvocationTree||node instanceof NewClassTree)&&!resolvedCall.test(node))valid=false;
            return valid?super.scan(node,unused):null;
        }

        @Override public Void visitReturn(ReturnTree node,Void unused){
            String target=method.getReturnType()==null?"void":resolve(method.getReturnType());
            valid=node.getExpression()==null?"void".equals(target):converts(target,node.getExpression(),node);
            return super.visitReturn(node,unused);
        }

        @Override public Void visitVariable(VariableTree node,Void unused){
            if(node.getType()!=null&&node.getInitializer()!=null)valid=converts(resolve(node.getType()),node.getInitializer(),node);
            return super.visitVariable(node,unused);
        }

        @Override public Void visitAssignment(AssignmentTree node,Void unused){
            String target=invocations.expressionType(owner,node.getVariable(),lexical.at(node),bindings,lexical);
            valid=converts(target,node.getExpression(),node);
            return super.visitAssignment(node,unused);
        }

        private String resolve(Tree syntax){return invocations.resolveType(owner,syntax.toString(),bindings);}
        private boolean converts(String target,ExpressionTree value,Tree scope){
            return invocations.coverageConversion(owner,value,target,lexical.at(scope),bindings,lexical);
        }
    }
}

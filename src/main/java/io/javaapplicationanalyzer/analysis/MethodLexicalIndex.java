package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;
import java.util.*;
import java.util.concurrent.CancellationException;
import java.util.function.Function;

/** Per-method lexical environments shared by static call consumers. Immutable maps
 * are shared until a declaration changes. Unknown names still shadow static types.
 * Pattern scopes require path-sensitive analysis and are conservatively masked. */
final class MethodLexicalIndex {
    /** 발생한 한도만 보관하여 같은 실행에서 중단된 메서드를 다시 색인하지 않는다. */
    static final class Limit extends RuntimeException {
        private static final long serialVersionUID=1L;
        Limit(String reason){super(reason,null,false,false);}
    }
    interface VariableType {
        String resolve(VariableTree variable,Map<String,String> scope,MethodLexicalIndex lexical);
    }
    private final Map<Tree,Map<String,String>> sites=new IdentityHashMap<>();
    private final Map<VariableTree,String> inferred=new IdentityHashMap<>();
    private final Map<TypePatternTree,String> inferredPatterns=new IdentityHashMap<>();
    private final Map<IdentifierTree,ValueFacts> constantUses=new IdentityHashMap<>();
    private final Set<IdentifierTree> localUses=Collections.newSetFromMap(new IdentityHashMap<>());
    private final Set<IdentifierTree> runtimeIntegralUses=Collections.newSetFromMap(new IdentityHashMap<IdentifierTree,Boolean>());
    private final Set<MethodInvocationTree> localCallReceivers=Collections.newSetFromMap(new IdentityHashMap<MethodInvocationTree,Boolean>());
    private final VariableType types;
    private final Function<String,String> patternTypes;
    private final Set<String> shadowedTypes=new HashSet<>();
    private final Set<String> unindexedTypes=new HashSet<>();
    private final Set<String> declaredParameters;
    private int visits;
    private long retainedBindings;
    private final Set<Map<String,String>> retained=Collections.newSetFromMap(new IdentityHashMap<Map<String,String>,Boolean>());
    private static final int MAX_NODES=100_000, MAX_DEPTH=256;
    MethodLexicalIndex(MethodTree method,Map<String,String> parametersAndFields,VariableType types,Function<String,String> patternTypes,
            java.util.function.BiFunction<RecordPatternTree,Integer,String> recordComponentType,
            Collection<String> typeParameters,Set<String> declaredParameters){
        this.types=Objects.requireNonNull(types);
        this.patternTypes=Objects.requireNonNull(patternTypes);
        this.declaredParameters=declaredParameters;
        Map<String,String> base=new HashMap<>(parametersAndFields);
        shadowedTypes.addAll(typeParameters);for(String name:typeParameters)base.putIfAbsent(name,"");
        if(method.getBody()==null)return;
        Deque<Tree> pending=new ArrayDeque<>();pending.add(method.getBody());int count=0;
        while(!pending.isEmpty()){
            if(Thread.currentThread().isInterrupted())throw new CancellationException();
            Tree node=pending.removeLast();if(++count>MAX_NODES)throw new Limit("스코프 열거 노드 수");
            if(node instanceof ClassTree){String name=((ClassTree)node).getSimpleName();if(!name.isEmpty()){shadowedTypes.add(name);unindexedTypes.add(name);base.putIfAbsent(name,"");}continue;}
            if(node instanceof TypePatternTree)base.put(((TypePatternTree)node).getName(),"");
            if(node instanceof RecordPatternTree){
                RecordPatternTree record=(RecordPatternTree)node;
                for(int i=0;i<record.getPatterns().size();i++){
                    Tree component=record.getPatterns().get(i);
                    if(component instanceof TypePatternTree&&"var".equals(((TypePatternTree)component).getType().toString())){
                        String type=recordComponentType.apply(record,i);
                        if(type!=null){inferredPatterns.put((TypePatternTree)component,type);retain(1);}
                    }
                }
            }
            pending.addAll(node.children());
        }
        Scope scope=new Scope(Collections.unmodifiableMap(base));
        for(VariableTree parameter:method.getParameters()){
            String name=parameter.getName();
            scope.localNames.add(name);
            if(IntegralSemantics.integralType(base.get(name)))scope.runtimeIntegrals.add(name);
        }
        walk(method.getBody(),scope,0);
        retained.clear();
    }
    long retainedBindings(){return retainedBindings;}
    String inferredType(VariableTree declaration){return inferred.get(declaration);}
    Integer intConstant(ExpressionTree expression){
        ValueFacts value=IntegralSemantics.constant(expression,constantUses::get);
        return value!=null&&"int".equals(value.primitiveType)?IntegralSemantics.exact(value):null;
    }
    boolean nonConstantIntegral(ExpressionTree expression){
        return IntegralSemantics.nonConstant(expression,runtimeIntegralUses::contains);
    }
    private void retain(long size){
        retainedBindings+=size;
        if(retainedBindings>1_000_000)throw new Limit("스코프 바인딩 수");
    }
    boolean typeShadowed(String syntax){int end=syntax.indexOf('<');String raw=end<0?syntax:syntax.substring(0,end);return shadowedTypes.contains(raw);}
    private boolean unresolvedDeclaration(String syntax){
        return typeShadowed(syntax)&&(!declaredParameters.contains(syntax)||unindexedTypes.contains(syntax));
    }
    Map<String,String> at(Tree site){Map<String,String> result=sites.get(site);if(result==null)throw new IllegalArgumentException("site outside lexical index");return result;}
    Map<String,String> atOr(Tree site,Map<String,String> fallback){return sites.getOrDefault(site,fallback);}
    /** 이름이 같은 필드가 있어도 지역 수신자에 필드 선언 근거를 사용하지 않는다. */
    boolean localCallReceiver(MethodInvocationTree call){return localCallReceivers.contains(call);}
    boolean localReference(IdentifierTree site){return localUses.contains(site);}
    /** 경로별 스코프를 보존하면서 제네릭 선언에 의존하는 타입만 선언 시점 타입으로 되돌린다. */
    Map<String,String> declarationTypesAt(Tree site,Map<String,String> receivers){
        Map<String,String> lexical=at(site);
        if(lexical==receivers)return receivers;
        Map<String,String> declaration=new HashMap<>(receivers);
        lexical.forEach((name,type)->{
            if(type.indexOf('#')>=0||type.contains("<unresolved-type-variable>"))declaration.put(name,type);
        });
        return declaration;
    }
    private static final class Scope {
        final Map<String,String> values;Map<String,String> frozen;
        final Map<String,ValueFacts> constants=new HashMap<>();
        final Set<String> runtimeIntegrals=new HashSet<>();
        final Set<String> localNames=new HashSet<>();
        Scope(Map<String,String> parent){values=new HashMap<>(parent);frozen=parent;}
        void bind(String name,String type){values.put(name,type==null?"":type);localNames.add(name);constants.remove(name);runtimeIntegrals.remove(name);frozen=null;}
        Map<String,String> snapshot(){if(frozen==null)frozen=Collections.unmodifiableMap(new HashMap<>(values));return frozen;}
        Scope child(){Scope child=new Scope(snapshot());child.constants.putAll(constants);child.runtimeIntegrals.addAll(runtimeIntegrals);child.localNames.addAll(localNames);return child;}
    }
    private void walkAll(Iterable<? extends Tree> nodes,Scope scope,int depth){if(nodes!=null)for(Tree node:nodes)walk(node,scope,depth);}
    private void remember(Tree node,Scope scope){
        Map<String,String> snapshot=scope.snapshot();
        if(retained.add(snapshot))retain(snapshot.size());
        sites.put(node,snapshot);
    }
    private void bindPatterns(Scope scope,Map<String,TypePatternTree> patterns){
        patterns.forEach((name,pattern)->{
            String type=pattern.getType()==null?"var":pattern.getType().toString();
            scope.bind(name,"var".equals(type)?inferredPatterns.get(pattern):unresolvedDeclaration(type)?null:patternTypes.apply(type));
        });
    }
    /** 공통 패턴 범위를 호출의 정적 타입 해석에도 적용한다. */
    private Scope branchScope(Scope parent,ExpressionTree condition,boolean truth){
        Scope child=parent.child();
        bindPatterns(child,PatternScope.patternScope(condition,truth,0));
        return child;
    }
    private Scope expressionScope(Scope parent,ExpressionTree condition,boolean truth){
        Map<String,TypePatternTree> patterns=PatternScope.patternScope(condition,truth,0);
        if(patterns.isEmpty())return parent;
        Scope child=parent.child();
        bindPatterns(child,patterns);
        return child;
    }
    private void walk(Tree node,Scope scope,int depth){
        if(node==null||node instanceof ClassTree)return;
        if(Thread.currentThread().isInterrupted())throw new CancellationException();
        if(++visits>MAX_NODES||depth>MAX_DEPTH)throw new Limit("스코프 탐색 노드 수 또는 깊이");
        int next=depth+1;
        if(node instanceof MethodInvocationTree||node instanceof NewClassTree||node instanceof ReturnTree
                ||node instanceof MemberReferenceTree||node instanceof ConditionalExpressionTree||node instanceof AssignmentTree){
            remember(node,scope);
        }
        if(node instanceof MethodInvocationTree){
            MethodInvocationTree call=(MethodInvocationTree)node;
            if(call.getMethodSelect() instanceof MemberSelectTree){
                ExpressionTree receiver=PathValueSemantics.unwrap(((MemberSelectTree)call.getMethodSelect()).getExpression());
                if(receiver instanceof IdentifierTree&&scope.localNames.contains(((IdentifierTree)receiver).getName())){
                    localCallReceivers.add(call);
                    retain(1);
                }
            }
        }
        if(node instanceof YieldTree)remember(((YieldTree)node).getValue(),scope);
        if(node instanceof IdentifierTree){
            IdentifierTree name=(IdentifierTree)node;
            if(scope.localNames.contains(name.getName())&&localUses.add(name))retain(1);
            ValueFacts constant=scope.constants.get(name.getName());
            if(constant!=null&&constantUses.putIfAbsent(name,constant)==null)retain(1);
            if(scope.runtimeIntegrals.contains(name.getName())&&runtimeIntegralUses.add(name))retain(1);
        }
        if(node instanceof BlockTree){walkAll(((BlockTree)node).getStatements(),scope.child(),next);return;}
        if(node instanceof VariableTree){
            VariableTree variable=(VariableTree)node;
            scope.bind(variable.getName(),"");
            if(variable.getInitializer()!=null)remember(variable,scope);
            walk(variable.getInitializer(),scope,next);
            Tree declared=variable.getType();
            String type=declared!=null&&unresolvedDeclaration(declared.toString())?"":types.resolve(variable,scope.values,this);
            if(declared==null&&type!=null){
                inferred.put(variable,type);
                retain(1);
            }
            scope.bind(variable.getName(),type);
            if(IntegralSemantics.integralType(type)){
                ExpressionTree initializer=variable.getInitializer();
                if(!variable.getModifiers().getFlags().contains(Modifier.FINAL)||initializer==null||nonConstantIntegral(initializer)){
                    scope.runtimeIntegrals.add(variable.getName());
                }else{
                    ValueFacts constant=IntegralSemantics.constant(initializer,constantUses::get);
                    if(constant!=null&&(ScalarConversion.widening(constant.primitiveType,type)
                            ||IntegralSemantics.intPromoted(constant.primitiveType)&&IntegralSemantics.within(type,constant.integer)!=null))
                        scope.constants.put(variable.getName(),IntegralSemantics.convert(type,constant).typed(type));
                }
            }
            return;
        }
        if(node instanceof BinaryTree&&(node.getKind()==Tree.Kind.CONDITIONAL_AND||node.getKind()==Tree.Kind.CONDITIONAL_OR)){
            BinaryTree condition=(BinaryTree)node;
            walk(condition.getLeftOperand(),scope,next);
            walk(condition.getRightOperand(),expressionScope(scope,condition.getLeftOperand(),node.getKind()==Tree.Kind.CONDITIONAL_AND),next);
            return;
        }
        if(node instanceof ConditionalExpressionTree){
            ConditionalExpressionTree choice=(ConditionalExpressionTree)node;
            walk(choice.getCondition(),scope,next);
            Scope yes=expressionScope(scope,choice.getCondition(),true),no=expressionScope(scope,choice.getCondition(),false);
            if(yes!=scope)remember(choice.getTrueExpression(),yes);
            if(no!=scope)remember(choice.getFalseExpression(),no);
            walk(choice.getTrueExpression(),yes,next);
            walk(choice.getFalseExpression(),no,next);
            return;
        }
        if(node instanceof IfTree){
            IfTree branch=(IfTree)node;
            walk(branch.getCondition(),scope,next);
            walk(branch.getThenStatement(),branchScope(scope,branch.getCondition(),true),next);
            walk(branch.getElseStatement(),branchScope(scope,branch.getCondition(),false),next);
            bindPatterns(scope,PatternScope.normalPatternScope(branch));
            return;
        }
        if(node instanceof ForLoopTree){ForLoopTree l=(ForLoopTree)node;Scope local=scope.child();walkAll(l.getInitializer(),local,next);walk(l.getCondition(),local,next);Scope matched=branchScope(local,l.getCondition(),true);walk(l.getStatement(),matched.child(),next);walkAll(l.getUpdate(),matched,next);return;}
        if(node instanceof EnhancedForLoopTree){EnhancedForLoopTree l=(EnhancedForLoopTree)node;walk(l.getExpression(),scope,next);Scope local=scope.child();walk(l.getVariable(),local,next);walk(l.getStatement(),local,next);return;}
        if(node instanceof WhileLoopTree){WhileLoopTree l=(WhileLoopTree)node;walk(l.getCondition(),scope,next);walk(l.getStatement(),branchScope(scope,l.getCondition(),true),next);return;}
        if(node instanceof DoWhileLoopTree){DoWhileLoopTree l=(DoWhileLoopTree)node;walk(l.getStatement(),scope.child(),next);walk(l.getCondition(),scope,next);return;}
        if(node instanceof TryTree){TryTree t=(TryTree)node;Scope resources=scope.child();walkAll(t.getResources(),resources,next);walk(t.getBlock(),resources,next);walkAll(t.getCatches(),scope,next);walk(t.getFinallyBlock(),scope,next);return;}
        if(node instanceof CatchTree){CatchTree c=(CatchTree)node;Scope local=scope.child();walk(c.getParameter(),local,next);walk(c.getBlock(),local,next);return;}
        if(node instanceof LambdaExpressionTree){LambdaExpressionTree l=(LambdaExpressionTree)node;Scope local=scope.child();walkAll(l.getParameters(),local,next);walk(l.getBody(),local,next);return;}
        if(node instanceof SwitchTree||node instanceof SwitchExpressionTree){
            List<? extends CaseTree> cases=node instanceof SwitchTree?((SwitchTree)node).getCases():((SwitchExpressionTree)node).getCases();
            walk(node instanceof SwitchTree?((SwitchTree)node).getExpression():((SwitchExpressionTree)node).getExpression(),scope,next);
            Scope group=scope.child();
            for(CaseTree c:cases){
                if(c.getStatements()!=null){walkAll(c.getExpressions(),group,next);walk(c.getGuard(),group,next);walkAll(c.getStatements(),group,next);}
                else{
                    Scope branch=scope.child();
                    if(node instanceof SwitchExpressionTree&&c.getBody() instanceof ExpressionTree)remember(c.getBody(),branch);
                    walk(c,branch,next);
                }
            }return;
        }
        walkAll(node.children(),scope,next);
    }
}

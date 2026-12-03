package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;
import io.javaapplicationanalyzer.analysis.ExpressionFlow.BranchValue;
import io.javaapplicationanalyzer.analysis.ExpressionFlow.ConditionPath;
import java.util.*;
import java.util.function.BiFunction;

/** Compiled leaf operations of the common control engine. Owns evaluation
 * order, abrupt completion and write-proof accounting. The semantic domain
 * supplies type/value transfer; it cannot implement a second control route. */
final class StatementFlow<V> {
    enum Kind { EMPTY, BREAK, CONTINUE, THROW, YIELD, DECLARE, ASSIGN, HEAP_ASSIGN, RETURN, INVOKE, CONSTRUCT, SCALAR_UPDATE, UNSUPPORTED }
    enum Unresolved { CONTROL_TARGET, TRANSFER }
    static final class Plan {
        final Kind kind;
        final StatementTree site,jumpTarget;
        final ExpressionTree value,assignmentTarget;
        private Plan(Kind kind,StatementTree site,ExpressionTree value,ExpressionTree assignmentTarget,StatementTree jumpTarget){
            this.kind=kind;this.site=site;this.value=value;this.assignmentTarget=assignmentTarget;this.jumpTarget=jumpTarget;
        }
        private static Plan op(Kind kind,StatementTree site,ExpressionTree value){return new Plan(kind,site,value,null,null);}
        static Plan compile(StatementTree site,StatementTree jumpTarget){
            if(site instanceof YieldTree)return op(Kind.YIELD,site,((YieldTree)site).getValue());
            if(site instanceof BreakTree)return new Plan(Kind.BREAK,site,null,null,jumpTarget);
            if(site instanceof ContinueTree)return new Plan(Kind.CONTINUE,site,null,null,jumpTarget);
            if(site.getKind()==Tree.Kind.EMPTY_STATEMENT)return op(Kind.EMPTY,site,null);
            if(site instanceof ThrowTree)return op(Kind.THROW,site,((ThrowTree)site).getExpression());
            if(site instanceof VariableTree)return op(Kind.DECLARE,site,((VariableTree)site).getInitializer());
            if(site instanceof ReturnTree)return op(Kind.RETURN,site,((ReturnTree)site).getExpression());
            if(site instanceof ExpressionStatementTree){
                ExpressionTree value=((ExpressionStatementTree)site).getExpression();
                if(value instanceof AssignmentTree){AssignmentTree assignment=(AssignmentTree)value;ExpressionTree target=PathValueSemantics.unwrap(assignment.getVariable());if(target instanceof ArrayAccessTree||target instanceof MemberSelectTree)return new Plan(Kind.HEAP_ASSIGN,site,assignment,target,null);return new Plan(Kind.ASSIGN,site,assignment,target,null);}
                if(value instanceof MethodInvocationTree)return op(Kind.INVOKE,site,value);
                if(value instanceof NewClassTree)return op(Kind.CONSTRUCT,site,value);
                if(value instanceof UnaryTree||value instanceof CompoundAssignmentTree)return op(Kind.SCALAR_UPDATE,site,value);
            }
            return op(Kind.UNSUPPORTED,site,null);
        }
        boolean heapWrite(){ExpressionTree update=kind==Kind.SCALAR_UPDATE?IntegralSemantics.updateOperand(value):null;return kind==Kind.HEAP_ASSIGN||kind==Kind.ASSIGN&&!(assignmentTarget instanceof IdentifierTree)||update instanceof MemberSelectTree||update instanceof ArrayAccessTree;}
    }
    interface Domain<V> {
        void bind(FlowPath<V> path);
        boolean trackingEffects();
        default boolean commonUpdate(ExpressionTree site,FlowPath<V> path){return false;}
        void declare(VariableTree site,ExpressionTree initializer);
        void store(StatementTree site,FlowPath<V> path,V value);
        default void store(StatementTree site,FlowPath<V> path,V value,ValueFacts facts){store(site,path,value);}
        boolean conditionReturn(ExpressionTree expression);
        String location(Tree tree);
        Boolean returnFlag(ExpressionTree expression,FlowPath<V> path);
        V returnValue(V value);
        default ValueFacts returnFacts(ValueFacts facts){return facts;}
        default String conversionTarget(Plan plan,FlowPath<V> path){return null;}
        default String conversionSource(ExpressionTree expression,FlowPath<V> path){return null;}
        ExceptionOutcome thrown(ExpressionTree expression,FlowPath<V> path,ReferenceValue reference);
        default Set<Object> nullThrow(){return null;}
        default List<BranchValue<FlowPath<V>,V>> uncertainUnbox(Plan plan,BranchValue<FlowPath<V>,V> evaluated,String target){return null;}
        void unresolved(StatementTree site,Unresolved reason);
    }
    private final ExpressionFlow<FlowPath<V>,V> expressions;
    private final Domain<V> domain;
    StatementFlow(ExpressionFlow<FlowPath<V>,V> expressions,Domain<V> domain){this.expressions=Objects.requireNonNull(expressions);this.domain=Objects.requireNonNull(domain);}
    private List<FlowPath<V>> abort(Plan plan,FlowPath<V> path,Unresolved reason){path.abort();domain.unresolved(plan.site,reason);return Collections.singletonList(path);}
    List<FlowPath<V>> execute(Plan plan,FlowPath<V> path){
        return execute(plan,path,null);
    }
    List<FlowPath<V>> execute(Plan plan,FlowPath<V> path,
            BiFunction<ExpressionTree,BranchValue<FlowPath<V>,V>,List<BranchValue<FlowPath<V>,V>>> yieldConversion){
        switch(plan.kind){
            case EMPTY:return Collections.singletonList(path);
            case BREAK:case CONTINUE:
                if(plan.jumpTarget==null)return abort(plan,path,Unresolved.CONTROL_TARGET);
                path.completion=FlowCompletion.jump(plan.kind==Kind.BREAK?FlowCompletion.Kind.BREAK:FlowCompletion.Kind.CONTINUE,plan.jumpTarget);
                return Collections.singletonList(path);
            case SCALAR_UPDATE:
                if(!domain.commonUpdate(plan.value,path))return abort(plan,path,Unresolved.TRANSFER);
                break;
            case UNSUPPORTED:return abort(plan,path,Unresolved.TRANSFER);
            case DECLARE:domain.declare((VariableTree)plan.site,plan.value);break;
            case RETURN:
                if(domain.conditionReturn(plan.value)){
                    List<FlowPath<V>> out=new ArrayList<>();
                    for(ConditionPath<FlowPath<V>> evaluated:expressions.conditions(plan.value,path,0,"RETURN BOOL "+domain.location(plan.site))){
                        if(!evaluated.path.terminal())evaluated.path.completion=FlowCompletion.returnedPacket((ReturnTree)plan.site,null,ValueFacts.UNKNOWN,evaluated.truth);
                        out.add(evaluated.path);
                    }
                    return out;
                }
                break;
            default:break;
        }
        int beforeWrites=path.mutations.size(),beforeCalls=path.verifiedCalls;
        List<FlowPath<V>> out=new ArrayList<>();
        List<BranchValue<FlowPath<V>,V>> converted=new ArrayList<>();
        for(BranchValue<FlowPath<V>,V> evaluated:expressions.value(plan.value,path,0)){
            FlowPath<V> current=evaluated.path;
            if(!current.terminal()&&yieldConversion!=null&&plan.kind==Kind.YIELD){
                converted.addAll(yieldConversion.apply(plan.value,evaluated));
                continue;
            }
            if(!current.terminal()&&(plan.kind==Kind.RETURN||plan.kind==Kind.DECLARE)&&plan.value!=null){
                String target=domain.conversionTarget(plan,current),source=domain.conversionSource(plan.value,current);
                ScalarConversion.Unboxing decision=ScalarConversion.unboxing(target,source,evaluated.facts);
                if(decision==ScalarConversion.Unboxing.NULL)current.completion=FlowCompletion.thrown(domain.nullThrow());
                else if(decision==ScalarConversion.Unboxing.UNKNOWN){
                    List<BranchValue<FlowPath<V>,V>> exits=domain.uncertainUnbox(plan,evaluated,target);
                    if(exits!=null){converted.addAll(exits);continue;}
                    current.abort();domain.unresolved(plan.site,Unresolved.TRANSFER);
                }
            }
            converted.add(evaluated);
        }
        for(BranchValue<FlowPath<V>,V> evaluated:converted){
            FlowPath<V> current=evaluated.path;
            if(!current.terminal())switch(plan.kind){
                case THROW:
                    ValueFacts thrown=evaluated.facts;
                    current.completion=thrown!=null&&thrown.exception!=null?FlowCompletion.thrownPacket(thrown.exception):
                            thrown!=null&&thrown.reference==ReferenceValue.NULL?FlowCompletion.thrown(domain.nullThrow()):
                                    FlowCompletion.thrownPacket(domain.thrown(plan.value,current,thrown==null?null:thrown.reference));break;
                case YIELD:current.completion=FlowCompletion.yieldedPacket(evaluated.origin,evaluated.facts);break;
                case RETURN:
                    domain.bind(current);
                    current.completion=FlowCompletion.returnedPacket((ReturnTree)plan.site,domain.returnValue(evaluated.origin),domain.returnFacts(evaluated.facts),domain.returnFlag(plan.value,current));break;
                case DECLARE:
                    domain.bind(current);domain.store(plan.site,current,evaluated.origin,evaluated.facts);break;
                default:break;
            }
            if(domain.trackingEffects()&&current.mutations.size()==beforeWrites&&
                    (plan.heapWrite()&&!current.thrown()||plan.kind==Kind.INVOKE&&current.verifiedCalls==beforeCalls))current.effectsUnknown=true;
            out.add(current);
        }
        return out;
    }
}

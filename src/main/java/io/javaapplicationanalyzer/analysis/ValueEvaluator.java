package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;
import java.util.*;
import java.util.function.Function;
import java.util.function.Supplier;

/** Common value interpreter. ExpressionFlow owns control decisions;
 * this interpreter owns ordered operands and suspended expression tails.
 * Domain adapters yield completed call exits, never replay an expression. */
final class ValueEvaluator<V,F> {
    enum Unresolved { EXPRESSION, CONDITIONAL, ARRAY_SHAPE, ARRAY_ELEMENT, CONVERSION }
    enum RuntimeFault {
        NULL_ARRAY("java.lang.NullPointerException"), ARRAY_BOUNDS("java.lang.ArrayIndexOutOfBoundsException"), ARRAY_STORE("java.lang.ArrayStoreException"), NEGATIVE_ARRAY_SIZE("java.lang.NegativeArraySizeException"), ARITHMETIC("java.lang.ArithmeticException"), CLASS_CAST("java.lang.ClassCastException"), NULL_RECEIVER("java.lang.NullPointerException");
        final String exceptionType;
        RuntimeFault(String exceptionType){this.exceptionType=exceptionType;}
    }
    static final class ArrayPlan {
        final String element; final int length;
        private final ArrayPlan nested;
        ArrayPlan(String element,int length){this(element,length,null);}
        private ArrayPlan(String element,int length,ArrayPlan nested){this.element=element;this.length=length;this.nested=nested;}
        /** Build the rectangular shape once from the already evaluated sizes.
         * The unallocated trailing rank remains part of the leaf element type. */
        static ArrayPlan rectangular(String leaf,List<Integer> dimensions){
            if(dimensions.isEmpty()||dimensions.size()>16)return null;
            long nodes=1,slots=0;
            for(Integer size:dimensions){if(size==null||size<0||size>256)return null;nodes*=size;slots+=nodes;if(slots>4096)return null;}
            ArrayPlan plan=null;String element=leaf;
            for(int i=dimensions.size()-1;i>=0;i--){plan=new ArrayPlan(element,dimensions.get(i),plan);element+="[]";}
            return plan;
        }
        interface Allocator<V>{EvaluatedValue<V> allocate(String element,int length,Map<String,EvaluatedValue<V>> slots,boolean defaults);}
        <V> EvaluatedValue<V> allocate(Map<String,EvaluatedValue<V>> slots,boolean defaults,Allocator<V> allocator){
            if(nested==null)return allocator.allocate(element,length,slots,defaults);
            Map<String,EvaluatedValue<V>> children=new LinkedHashMap<>();
            for(int i=0;i<length;i++){
                EvaluatedValue<V> child=nested.allocate(Collections.emptyMap(),true,allocator);
                if(child==null||child.origin==null)return EvaluatedValue.unknown();
                children.put(Integer.toString(i),child);
            }
            return allocator.allocate(element,length,children,false);
        }
    }
    static final class Protocol<V> {
        final List<ExpressionTree> operands;
        final Function<List<EvaluatedValue<V>>,V> complete;
        Protocol(List<ExpressionTree> operands,Function<List<EvaluatedValue<V>>,V> complete){
            this.operands=Collections.unmodifiableList(new ArrayList<>(operands));this.complete=Objects.requireNonNull(complete);
        }
    }
    /** 선언 선택과 변환 계획은 인자 실행 전에 고정한다. 재개된 경로에서도
     * 동일한 선언을 사용하며 업무 모델의 구체 타입은 이 경계에 노출하지 않는다. */
    static final class InvocationPlan {
        final Object declaration;
        final List<String> operandTypes;
        final Boolean instance;
        InvocationPlan(Object declaration,List<String> operandTypes,Boolean instance){
            this.declaration=declaration;
            this.operandTypes=operandTypes==null?null:Collections.unmodifiableList(new ArrayList<>(operandTypes));
            this.instance=instance;
        }
    }
    static final class CallOperands<V,F> {
        final V receiverBefore,receiverOrigin;
        final F factory;
        final InvocationPlan plan;
        final RuntimeReceiverGuard.Snapshot receiverSnapshot;
        final List<V> arguments;
        final List<ValueFacts> facts;
        final List<ArgumentBinding> argumentBindings;
        CallOperands(V before,V origin,F factory,List<V> arguments,List<ValueFacts> facts){this(before,origin,factory,arguments,facts,null);}
        CallOperands(V before,V origin,F factory,List<V> arguments,List<ValueFacts> facts,InvocationPlan plan){this(before,origin,factory,arguments,facts,plan,null);}
        CallOperands(V before,V origin,F factory,List<V> arguments,List<ValueFacts> facts,InvocationPlan plan,RuntimeReceiverGuard.Snapshot receiverSnapshot){
            this(before,origin,factory,arguments,facts,plan,receiverSnapshot,Collections.emptyList());
        }
        CallOperands(V before,V origin,F factory,List<V> arguments,List<ValueFacts> facts,InvocationPlan plan,RuntimeReceiverGuard.Snapshot receiverSnapshot,List<ArgumentBinding> bindings){
            if(arguments.size()!=facts.size()||!bindings.isEmpty()&&bindings.size()!=arguments.size())throw new IllegalArgumentException("operand/fact count");
            this.argumentBindings=Collections.unmodifiableList(new ArrayList<>(bindings));
            this.receiverBefore=before;this.receiverOrigin=origin;this.factory=factory;this.plan=plan;this.receiverSnapshot=receiverSnapshot;
            this.arguments=Collections.unmodifiableList(new ArrayList<>(arguments));
            this.facts=Collections.unmodifiableList(new ArrayList<>(facts));
        }
    }
    interface Domain<V,F> {
        default ValueFacts staticField(MemberSelectTree site){return null;}
        boolean begin(int nesting);
        boolean limited();
        /** Monotone count of effects the adapter could not prove. */
        default long unresolvedEffectEpoch(){return 0;}
        default FaultConstraint captureConstraint(FaultConstraint constraint){return constraint;}
        default RuntimeReceiverGuard.Snapshot captureReceiver(ExpressionTree receiver){return null;}
        default ArgumentBinding captureArgument(ExpressionTree argument){return null;}
        default List<ExpressionFlow.BranchValue<FlowPath<V>,V>> splitBooleanArgument(ExpressionTree argument,EvaluatedValue<V> packet){return Collections.emptyList();}
        V read(String name);
        default EvaluatedValue<V> identifierPacket(IdentifierTree site){V value=read(site.getName());return new EvaluatedValue<>(value,facts(site,value));}
        V literal(LiteralTree site);
        EvaluatedValue<V> arrayAccessPacket(ArrayAccessTree site,V array,Integer index);
        /** Array stores consume the already evaluated RHS. No adapter may
         * reconstruct value facts by reading the expression a second time. */
        EvaluatedValue<V> arrayAssignPacket(AssignmentTree site,V array,Integer index,EvaluatedValue<V> value,RuntimeTypeRelations.Relation relation);
        default RuntimeTypeRelations.Relation arrayStorePacket(AssignmentTree site,V array,EvaluatedValue<V> value){return RuntimeTypeRelations.Relation.UNKNOWN;}
        default boolean terminated(){return false;}
        ArrayPlan arrayPlan(NewArrayTree site,List<Integer> dimensions);
        ReferenceValue.Nullness arrayNullness(ExpressionTree receiver,V array);
        Integer arrayLength(V array);
        Integer integerFact(ExpressionTree site,V value);
        default ValueFacts facts(ExpressionTree site,V value){return ValueFacts.syntax(site,integerFact(site,value));}
        V signedLiteral(UnaryTree site,V value);
        void runtimeFault(ExpressionTree site,RuntimeFault fault);
        void prepareArrayElement(ArrayPlan plan,ExpressionTree element);
        boolean compatibleElement(ArrayPlan plan,V value);
        EvaluatedValue<V> arrayPacket(NewArrayTree site,ArrayPlan plan,Map<String,EvaluatedValue<V>> slots);
        EvaluatedValue<V> memberPacket(MemberSelectTree site,V object);
        ExpressionTree selected(ConditionalExpressionTree site);
        Protocol<V> protocol(ExpressionTree site);
        boolean supportsBinary(BinaryTree site);
        V binary(BinaryTree site,V left,V right);
        V assign(AssignmentTree site,V value);
        default V assign(AssignmentTree site,EvaluatedValue<V> value){return assign(site,value.origin);}
        default String integralType(ExpressionTree site){return null;}
        default String numericType(ExpressionTree site){return integralType(site); }
        default String declaredScalarType(ExpressionTree site){return null;}
        default String assignmentType(ExpressionTree target){return declaredScalarType(target);}
        default String invocationArgumentType(MethodInvocationTree site,int index){return null;}
        default List<String> invocationArgumentTypes(MethodInvocationTree site){
            List<String> types=new ArrayList<>();for(int i=0;i<site.getArguments().size();i++)types.add(invocationArgumentType(site,i));return types;
        }
        default InvocationPlan prepareInvocation(MethodInvocationTree site){
            return new InvocationPlan(null,invocationArgumentTypes(site),null);
        }
        default List<String> constructionArgumentTypes(NewClassTree site){return null;}
        default InvocationPlan prepareConstruction(NewClassTree site){return new InvocationPlan(null,constructionArgumentTypes(site),null);}
        default EvaluatedValue<V> constructPacket(NewClassTree site,List<EvaluatedValue<V>> arguments,InvocationPlan plan){return constructPacket(site,arguments);}
        default boolean booleanExpression(ExpressionTree site){return false;}
        default V booleanResult(ExpressionTree site,V left,V right){return null;}
        default boolean scalarUpdate(ExpressionTree site){return false;}
        default boolean writeScalar(ExpressionTree site,String name,EvaluatedValue<V> value){return false;}
        default String localScalarType(String name){return "int";}
        default String heapScalarType(ExpressionTree target){return null;}
        default boolean arrayScalarWrite(ExpressionTree site,V array,Integer index,EvaluatedValue<V> value){return false;}
        default V integralStorage(ExpressionTree site,String type,V value){return value;}
        /** 참조 변환은 새 객체를 만들지 않으며 실제 할당 identity를 보존한다. */
        default RuntimeTypeRelations.Relation referenceCast(TypeCastTree site,EvaluatedValue<V> value){return RuntimeTypeRelations.Relation.UNKNOWN;}
        default boolean referenceCastSupported(TypeCastTree site){return false;}
        default Boolean referenceEquality(V left,V right){return null;}
        default List<ExpressionFlow.BranchValue<FlowPath<V>,V>> referenceComparison(BinaryTree site,FaultConstraint reference){return null;}
        default V integralCast(TypeCastTree site,V value){return integralResult(site,site.getType().toString(),value,null); }
        default boolean instanceCall(MethodInvocationTree site,ExpressionTree receiver){return false;}
        default boolean instanceMember(MemberSelectTree site){return false;}
        default boolean fieldAssignmentSupported(MemberSelectTree site){return false;}
        default boolean fieldWrite(MemberSelectTree site,V receiver,EvaluatedValue<V> value){return false;}
        default ValueFacts pureBoolean(ExpressionTree site){return null;}
        default V integralResult(ExpressionTree site,String type,V left,V right){return null;}
        default void uncertainArithmetic(ExpressionTree site){}
        /** 이미 평가된 정상 결과와 암묵 예외의 경로를 분리한다. */
        default List<ExpressionFlow.BranchValue<FlowPath<V>,V>> implicitFault(ExpressionTree site,RuntimeFault reason,EvaluatedValue<V> normal){return null;}
        default List<ExpressionFlow.BranchValue<FlowPath<V>,V>> implicitFault(ExpressionTree site,RuntimeFault reason,EvaluatedValue<V> normal,FaultConstraint constraint){return implicitFault(site,reason,normal);}
        V construct(NewClassTree site,List<V> arguments);
        default EvaluatedValue<V> constructPacket(NewClassTree site,List<EvaluatedValue<V>> arguments){
            List<V> values=new ArrayList<>(arguments.size());for(EvaluatedValue<V> arg:arguments)values.add(arg.origin);V result=construct(site,Collections.unmodifiableList(values));return new EvaluatedValue<>(result,facts(site,result));
        }
        F factory(MethodInvocationTree site,ExpressionTree receiver);
        void unknownReceiver(ExpressionTree receiver);
        V invoke(MethodInvocationTree site,CallOperands<V,F> operands);
        default EvaluatedValue<V> invokePacket(MethodInvocationTree site,CallOperands<V,F> operands){V origin=invoke(site,operands);return new EvaluatedValue<>(origin,facts(site,origin));}
        void unresolved(ExpressionTree site,Unresolved reason);
        /** Shared expression scheduler at the current evaluation boundary. Null
         * means the domain does not implement branch execution. A non-null list
         * represents completed independent paths, not an instruction to replay. */
        default List<ExpressionFlow.BranchValue<FlowPath<V>,V>> branchExpression(ExpressionTree site,int nesting){return null;}
        default List<ExpressionFlow.BranchValue<FlowPath<V>,V>> branchCondition(ExpressionTree site,int nesting){return null;}
        default List<ExpressionFlow.BranchValue<FlowPath<V>,V>> takeExits(){return Collections.emptyList();}
        default void bindExit(FlowPath<V> path){throw new IllegalStateException("branch binding not supported");}
    }
    private final Domain<V,F> domain;
    private boolean abrupt;
    private long unresolvedTransfers;
    ValueEvaluator(Domain<V,F> domain){this.domain=Objects.requireNonNull(domain);}
    V evaluate(ExpressionTree site){return evaluatePacket(site).origin;}
    EvaluatedValue<V> evaluatePacket(ExpressionTree site){return evaluate(site,0);}
    private boolean halted(){return abrupt||domain.limited()||domain.terminated();}
    private EvaluatedValue<V> packet(ExpressionTree site,V value){return halted()?EvaluatedValue.unknown():new EvaluatedValue<>(value,domain.facts(site,value));}
    private EvaluatedValue<V> unbox(ExpressionTree site,EvaluatedValue<V> packet){
        String type=domain.declaredScalarType(site),primitive=ScalarConversion.primitive(type);
        if(primitive==null&&packet.facts.box==null)return packet;
        if(packet.facts.reference==ReferenceValue.NULL)return fault(site,RuntimeFault.NULL_RECEIVER);
        if(packet.facts.box==null){EvaluatedValue<V> normal=new EvaluatedValue<>(packet.origin,ValueFacts.UNKNOWN.typed(primitive));return check(site,RuntimeFault.NULL_RECEIVER,nullFailure(referenceNullness(packet.facts)),normal,domain.captureConstraint(FaultConstraint.reference(site)));}
        return new EvaluatedValue<>(packet.origin,packet.facts.box.payload);
    }
    private EvaluatedValue<V> assignmentConversion(ExpressionTree source,String target,EvaluatedValue<V> packet){
        if(target==null)return packet;
        return assignmentConversion(source,domain.declaredScalarType(source),target,packet);
    }
    private EvaluatedValue<V> assignmentConversion(ExpressionTree source,String sourceType,String target,EvaluatedValue<V> packet){
        ScalarConversion.Unboxing decision=ScalarConversion.unboxing(target,sourceType,packet.facts);
        if(decision==ScalarConversion.Unboxing.NULL)return fault(source,RuntimeFault.NULL_RECEIVER);
        if(decision==ScalarConversion.Unboxing.UNKNOWN)return check(source,RuntimeFault.NULL_RECEIVER,null,new EvaluatedValue<>(packet.origin,ValueFacts.UNKNOWN.typed(target)),domain.captureConstraint(FaultConstraint.reference(source)));
        return new EvaluatedValue<>(packet.origin,ValueFacts.stored(target,packet.facts).withLiteral(packet.facts.literal));
    }
    private boolean comparisonUnboxes(BinaryTree site){
        if(site.getKind()!=Tree.Kind.EQUAL_TO&&site.getKind()!=Tree.Kind.NOT_EQUAL_TO)return true;
        String a=domain.declaredScalarType(site.getLeftOperand()),b=domain.declaredScalarType(site.getRightOperand());
        return RuntimeTypeRelations.primitive(a)||RuntimeTypeRelations.primitive(b);
    }
    /** Execute the normal continuation only after a proven or conservatively
     * split check. The operand packet is already evaluated; no AST replay. */
    private EvaluatedValue<V> check(ExpressionTree site,RuntimeFault reason,Boolean failure,EvaluatedValue<V> normal){
        return check(site,reason,failure,normal,null);
    }
    private EvaluatedValue<V> check(ExpressionTree site,RuntimeFault reason,Boolean failure,EvaluatedValue<V> normal,FaultConstraint constraint){
        if(Boolean.TRUE.equals(failure))return fault(site,reason);
        if(Boolean.FALSE.equals(failure))return normal;
        List<ExpressionFlow.BranchValue<FlowPath<V>,V>> exits=domain.implicitFault(site,reason,normal,constraint);
        if(exits!=null)return branch(exits);
        unresolvedTransfers++;domain.unresolved(site,Unresolved.EXPRESSION);return normal;
    }
    private <R> R checked(ExpressionTree site,RuntimeFault reason,Boolean failure,FaultConstraint constraint,Supplier<R> next){
        return then(()->check(site,reason,failure,EvaluatedValue.unknown(),constraint),ignored->halted()?null:next.get());
    }
    private EvaluatedValue<V> checkedValue(ExpressionTree site,RuntimeFault reason,Boolean failure,Supplier<EvaluatedValue<V>> next){
        return checkedValue(site,reason,failure,null,next);
    }
    private EvaluatedValue<V> checkedValue(ExpressionTree site,RuntimeFault reason,Boolean failure,FaultConstraint constraint,Supplier<EvaluatedValue<V>> next){
        return then(()->check(site,reason,failure,EvaluatedValue.unknown(),constraint),ignored->halted()?EvaluatedValue.unknown():next.get());
    }
    private static Boolean nullFailure(ReferenceValue.Nullness ref){return ref==null?null:ref==ReferenceValue.Nullness.NULL;}
    private static Boolean boundsFailure(Integer length,ValueFacts index){
        if(index.integer!=null){if(index.integer.upper<0||length!=null&&index.integer.lower>=length)return true;
            if(length!=null&&index.integer.lower>=0&&index.integer.upper<length)return false;}
        return length!=null&&length==0?Boolean.TRUE:null;
    }
    private static Boolean relationFailure(RuntimeTypeRelations.Relation relation){return relation==RuntimeTypeRelations.Relation.UNKNOWN?null:relation==RuntimeTypeRelations.Relation.NO;}
    private EvaluatedValue<V> fault(ExpressionTree site,RuntimeFault reason){abrupt=true;domain.runtimeFault(site,reason);return EvaluatedValue.unknown();}
    private EvaluatedValue<V> unresolved(ExpressionTree site,Unresolved reason){unresolvedTransfers++;domain.unresolved(site,reason);return EvaluatedValue.unknown();}
    /** A split carries evaluated exits and the unevaluated expression tail.
     * Each tail frame is appended only at the child boundary. No prefix replay. */
    private static final class Split extends RuntimeException {
        private static final long serialVersionUID=1L;

        final List<?> exits;
        final List<Function<Object,Object>> tail=new ArrayList<>();
        final long transfers;
        Split(List<?> exits,long transfers){super(null,null,false,false);this.exits=exits;this.transfers=transfers;}
        @SuppressWarnings("unchecked") <T,R> void append(Function<T,R> next){tail.add(v->next.apply((T)v));}
    }
    private <T,R> R then(Supplier<T> child,Function<T,R> next){
        T value;try{value=child.get();}catch(Split split){split.append(next);throw split;}return next.apply(value);
    }
    List<ExpressionFlow.BranchValue<FlowPath<V>,V>> evaluateBranches(ExpressionTree site,FlowPath<V> path){
        return branchResults(path,()->evaluatePacket(site));
    }
    /** Conversion at the already evaluated argument boundary, including unboxing exits. */
    List<ExpressionFlow.BranchValue<FlowPath<V>,V>> evaluateConvertedBranches(ExpressionTree site,FlowPath<V> path,String target){
        return branchResults(path,()->then(()->evaluate(site,0),packet->halted()?EvaluatedValue.unknown():assignmentConversion(site,target,packet)));
    }
    /** 이미 평가한 값에 변환을 적용하며 필요한 언박싱 예외도 전달한다. */
    List<ExpressionFlow.BranchValue<FlowPath<V>,V>> convertEvaluatedBranch(ExpressionTree site,String sourceType,String target,
            ExpressionFlow.BranchValue<FlowPath<V>,V> selected){
        EvaluatedValue<V> packet=new EvaluatedValue<>(selected.origin,selected.facts==null?ValueFacts.UNKNOWN:selected.facts);
        return branchResults(selected.path,()->sourceType==null?assignmentConversion(site,target,packet):
                assignmentConversion(site,sourceType,target,packet));
    }
    private List<ExpressionFlow.BranchValue<FlowPath<V>,V>> branchResults(FlowPath<V> path,Supplier<EvaluatedValue<V>> evaluate){
        List<ExpressionFlow.BranchValue<FlowPath<V>,V>> out=new ArrayList<>();
        try{EvaluatedValue<V> value=evaluate.get();out.add(new ExpressionFlow.BranchValue<>(path,value.origin,value.facts));}
        catch(Split split){resume(split,out);}return out;
    }
    private void resume(Split first,List<ExpressionFlow.BranchValue<FlowPath<V>,V>> out){
        // Worklist, not recursion across successive sibling calls.
        Deque<Runnable> work=new ArrayDeque<>();enqueue(first,out,work);
        while(!work.isEmpty()){if(Thread.currentThread().isInterrupted())throw new java.util.concurrent.CancellationException();work.pop().run();}
    }
    @SuppressWarnings("unchecked") private void enqueue(Split split,List<ExpressionFlow.BranchValue<FlowPath<V>,V>> out,Deque<Runnable> work){
        for(int index=split.exits.size()-1;index>=0;index--){
            ExpressionFlow.BranchValue<FlowPath<V>,V> branch=(ExpressionFlow.BranchValue<FlowPath<V>,V>)split.exits.get(index);
            work.push(()->{
                domain.bindExit(branch.path);abrupt=false;unresolvedTransfers=split.transfers;
                Object value=new EvaluatedValue<>(branch.origin,branch.facts==null?ValueFacts.UNKNOWN:branch.facts);int i=0;
                try{
                    for(;i<split.tail.size()&&!halted();i++)value=split.tail.get(i).apply(value);
                    EvaluatedValue<V> result=halted()?EvaluatedValue.unknown():(EvaluatedValue<V>)value;
                    out.add(new ExpressionFlow.BranchValue<>(branch.path,result.origin,result.facts));
                }catch(Split next){next.tail.addAll(split.tail.subList(i+1,split.tail.size()));enqueue(next,out,work);}
            });
        }
    }
    private EvaluatedValue<V> child(ExpressionTree site,int depth,Function<EvaluatedValue<V>,EvaluatedValue<V>> next){
        return then(()->evaluate(site,depth),value->halted()?EvaluatedValue.unknown():next.apply(value));
    }
    private EvaluatedValue<V> operands(List<? extends ExpressionTree> sites,int depth,int start,List<EvaluatedValue<V>> prefix,Function<List<EvaluatedValue<V>>,EvaluatedValue<V>> complete){return operands(sites,depth,start,prefix,complete,null);}
    private EvaluatedValue<V> operands(List<? extends ExpressionTree> sites,int depth,int start,List<EvaluatedValue<V>> prefix,Function<List<EvaluatedValue<V>>,EvaluatedValue<V>> complete,List<String> targetTypes){
        List<EvaluatedValue<V>> values=new ArrayList<>(prefix);
        for(int i=start;i<sites.size();i++){
            EvaluatedValue<V> value;
            final int current=i;
            try{value=then(()->evaluate(sites.get(current),depth),packet->{
                if(halted())return packet;
                ArgumentBinding binding=domain.captureArgument(sites.get(current));
                return then(()->targetTypes==null?packet:assignmentConversion(sites.get(current),targetTypes.get(current),packet),converted->{
                    if(halted())return converted;
                    if(converted.facts.flag==null&&"boolean".equals(converted.facts.primitiveType)){
                        List<ExpressionFlow.BranchValue<FlowPath<V>,V>> exits=domain.splitBooleanArgument(sites.get(current),converted);
                        if(!exits.isEmpty())return then(()->branch(exits),v->v.withArgumentBinding(binding));
                    }
                    return converted.withArgumentBinding(binding);
                });
            });}catch(Split split){
                final int next=i+1;final List<EvaluatedValue<V>> snapshot=new ArrayList<>(values);
                split.append((EvaluatedValue<V> packet)->{if(halted())return EvaluatedValue.unknown();List<EvaluatedValue<V>> resumed=new ArrayList<>(snapshot);resumed.add(packet);return operands(sites,depth,next,resumed,complete,targetTypes);});throw split;
            }
            if(halted())return EvaluatedValue.unknown();values.add(value);
        }
        return complete.apply(Collections.unmodifiableList(values));
    }
    static <V> List<V> origins(List<EvaluatedValue<V>> packets){List<V> values=new ArrayList<>(packets.size());for(EvaluatedValue<V> packet:packets)values.add(packet.origin);return Collections.unmodifiableList(values);}
    private EvaluatedValue<V> branch(List<ExpressionFlow.BranchValue<FlowPath<V>,V>> paths){
        // Even a single path may be a new fork. Bind it through the same
        // continuation worklist rather than retaining the caller's old roots.
        throw new Split(paths,unresolvedTransfers);
    }
    private EvaluatedValue<V> evaluate(ExpressionTree site,int depth){
        if(site==null||halted()||!domain.begin(depth))return EvaluatedValue.unknown();
        if(site instanceof IdentifierTree)return domain.identifierPacket((IdentifierTree)site);
        if(site instanceof LiteralTree)return packet(site,domain.literal((LiteralTree)site));
        if(site instanceof ArrayAccessTree){
            ArrayAccessTree access=(ArrayAccessTree)site;
            return child(access.getExpression(),depth+1,array->{
                ReferenceValue.Nullness reference=array.facts.reference!=null?array.facts.reference.nullness:domain.arrayNullness(access.getExpression(),array.origin);
                Integer length=domain.arrayLength(array.origin);FaultConstraint receiverCheck=domain.captureConstraint(FaultConstraint.reference(access.getExpression()));
                return child(access.getIndex(),depth+1,indexValue->then(()->unbox(access.getIndex(),indexValue),convertedIndex->{
                    if(halted())return EvaluatedValue.unknown();Integer index=IntegralSemantics.exact(convertedIndex.facts);
                    return checkedValue(site,RuntimeFault.NULL_ARRAY,nullFailure(reference),receiverCheck,()->checkedValue(site,RuntimeFault.ARRAY_BOUNDS,boundsFailure(length,convertedIndex.facts),domain.captureConstraint(FaultConstraint.bounds(access.getIndex(),length)),()->{
                        EvaluatedValue<V> result=domain.arrayAccessPacket(access,array.origin,index);return halted()?EvaluatedValue.unknown():result;
                    }));
                }));
            });
        }
        if(site instanceof NewArrayTree)return dimensions((NewArrayTree)site,depth,0,Collections.emptyList(),unresolvedTransfers,domain.unresolvedEffectEpoch());
        if(site instanceof TypeCastTree&&domain.numericType(site)!=null){TypeCastTree cast=(TypeCastTree)site;return child(cast.getExpression(),depth+1,raw->then(()->unbox(cast.getExpression(),raw),v->halted()?EvaluatedValue.unknown():new EvaluatedValue<>(domain.integralCast(cast,v.origin),NumericSemantics.convert(cast.getType().toString(),v.facts).typed(cast.getType().toString()))));}
        if(site instanceof TypeCastTree){
            TypeCastTree cast=(TypeCastTree)site;
            return child(cast.getExpression(),depth+1,value->{
                RuntimeTypeRelations.Relation relation=domain.referenceCast(cast,value);
                if(relation==RuntimeTypeRelations.Relation.YES)return value;
                if(relation==RuntimeTypeRelations.Relation.NO)return fault(site,RuntimeFault.CLASS_CAST);
                if(!domain.referenceCastSupported(cast))return unresolved(site,Unresolved.EXPRESSION);
                return check(site,RuntimeFault.CLASS_CAST,null,value);
            });
        }
        if(site instanceof MemberSelectTree){MemberSelectTree member=(MemberSelectTree)site;
            ValueFacts constant=domain.staticField(member);
            if(constant!=null)return new EvaluatedValue<>(null,constant);
            return child(member.getExpression(),depth+1,object->{
            Supplier<EvaluatedValue<V>> read=()->{EvaluatedValue<V> result=domain.memberPacket(member,object.origin);return halted()?EvaluatedValue.unknown():result;};
            return domain.instanceMember(member)?checkedValue(site,RuntimeFault.NULL_RECEIVER,nullFailure(object.facts.reference==null?null:object.facts.reference.nullness),domain.captureConstraint(FaultConstraint.reference(member.getExpression())),read):read.get();
        });}
        if((site instanceof CompoundAssignmentTree||site instanceof UnaryTree&&IntegralSemantics.step(site.getKind())!=null)&&domain.scalarUpdate(site))return updateScalar(site,depth);
        if(site instanceof UnaryTree&&IntegralRange.intConstant(site)!=null){UnaryTree signed=(UnaryTree)site;return child(signed.getExpression(),depth+1,v->packet(site,domain.signedLiteral(signed,v.origin)));}
        if(site instanceof UnaryTree&&IntegralSemantics.unary(site.getKind())&&domain.numericType(site)!=null){String type=domain.numericType(site);return child(((UnaryTree)site).getExpression(),depth+1,raw->then(()->unbox(((UnaryTree)site).getExpression(),raw),v->halted()?EvaluatedValue.unknown():new EvaluatedValue<>(domain.integralResult(site,type,v.origin,null),NumericSemantics.unary(site.getKind(),v.facts,type).typed(type))));}
        if(site instanceof ParenthesizedTree)return evaluate(((ParenthesizedTree)site).getExpression(),depth+1);
        if(site instanceof ConditionalExpressionTree||site instanceof SwitchExpressionTree){
            List<ExpressionFlow.BranchValue<FlowPath<V>,V>> paths=domain.branchExpression(site,depth+1);
            if(paths!=null)return branch(paths);
            if(site instanceof ConditionalExpressionTree){
                ExpressionTree selected=domain.selected((ConditionalExpressionTree)site);
                if(selected==null)return unresolved(site,Unresolved.CONDITIONAL);
                String type=domain.declaredScalarType(site);
                return child(selected,depth+1,packet->RuntimeTypeRelations.primitive(type)?assignmentConversion(selected,type,packet):packet);
            }
            return unresolved(site,Unresolved.CONDITIONAL);
        }
        if(site.getKind()==Tree.Kind.CONDITIONAL_AND||site.getKind()==Tree.Kind.CONDITIONAL_OR||site.getKind()==Tree.Kind.LOGICAL_COMPLEMENT){
            List<ExpressionFlow.BranchValue<FlowPath<V>,V>> paths=domain.branchCondition(site,depth+1);
            if(paths!=null)return branch(paths);
        }
        ValueFacts booleanFacts=domain.pureBoolean(site);if(booleanFacts!=null)return new EvaluatedValue<>(null,booleanFacts);
        if(site instanceof UnaryTree&&site.getKind()==Tree.Kind.LOGICAL_COMPLEMENT&&domain.booleanExpression(site))return child(((UnaryTree)site).getExpression(),depth+1,v->new EvaluatedValue<>(domain.booleanResult(site,v.origin,null),BooleanSemantics.result(v.facts.flag==null?null:!v.facts.flag)));
        Protocol<V> protocol=domain.protocol(site);
        if(protocol!=null)return operands(protocol.operands,depth+1,0,Collections.emptyList(),args->{
            V value=protocol.complete.apply(args);
            List<ExpressionFlow.BranchValue<FlowPath<V>,V>> exits=domain.takeExits();
            if(!exits.isEmpty())return branch(exits);
            return packet(site,value);
        });
        if(site instanceof BinaryTree){BinaryTree binary=(BinaryTree)site;String integral=IntegralSemantics.binary(site.getKind())?domain.numericType(site):null;boolean comparison=ValueFacts.comparison(site.getKind());Tree.Kind kind=site.getKind();boolean shortCircuit=kind==Tree.Kind.CONDITIONAL_AND||kind==Tree.Kind.CONDITIONAL_OR;boolean logical=(BooleanSemantics.eager(kind)||shortCircuit)&&domain.booleanExpression(site);
            if(!logical&&(shortCircuit||integral==null&&!comparison&&!domain.supportsBinary(binary)))return unresolved(site,Unresolved.EXPRESSION);
            final boolean unboxOperands=logical||integral!=null||comparison&&comparisonUnboxes(binary);
            return child(binary.getLeftOperand(),depth+1,rawLeft->then(()->unboxOperands?unbox(binary.getLeftOperand(),rawLeft):rawLeft,left->{
                if(halted())return EvaluatedValue.unknown();
                if(shortCircuit){if(left.facts.flag==null)return unresolved(site,Unresolved.CONDITIONAL);if(left.facts.flag!=(kind==Tree.Kind.CONDITIONAL_AND))return new EvaluatedValue<>(left.origin,BooleanSemantics.result(left.facts.flag));}
                return child(binary.getRightOperand(),depth+1,rawRight->then(()->unboxOperands?unbox(binary.getRightOperand(),rawRight):rawRight,right->{
                    if(halted())return EvaluatedValue.unknown();
                    if(comparison){
                        return compare(binary,left,right,unboxOperands);
                    }
                    if(logical)return new EvaluatedValue<>(domain.booleanResult(site,left.origin,right.origin),BooleanSemantics.calculate(kind,left.facts,right.facts));
                    if(integral==null)return packet(site,domain.binary(binary,left.origin,right.origin));return numericOperation(site,kind,left,right,integral);
                }));
            }));
        }
        if(site instanceof AssignmentTree){AssignmentTree assignment=(AssignmentTree)site;ExpressionTree target=PathValueSemantics.unwrap(assignment.getVariable());
            if(target instanceof ArrayAccessTree){ArrayAccessTree access=(ArrayAccessTree)target;return child(access.getExpression(),depth+1,array->{
                ReferenceValue.Nullness reference=array.facts.reference!=null?array.facts.reference.nullness:domain.arrayNullness(access.getExpression(),array.origin);Integer length=domain.arrayLength(array.origin);FaultConstraint receiverCheck=domain.captureConstraint(FaultConstraint.reference(access.getExpression()));
                return child(access.getIndex(),depth+1,indexValue->then(()->unbox(access.getIndex(),indexValue),convertedIndex->{if(halted())return EvaluatedValue.unknown();Integer index=IntegralSemantics.exact(convertedIndex.facts);FaultConstraint indexCheck=domain.captureConstraint(FaultConstraint.bounds(access.getIndex(),length));return child(assignment.getExpression(),depth+1,rawValue->then(()->assignmentConversion(assignment.getExpression(),domain.assignmentType(access),rawValue),value->{
                    if(halted())return EvaluatedValue.unknown();
                    return checkedValue(site,RuntimeFault.NULL_ARRAY,nullFailure(reference),receiverCheck,()->checkedValue(site,RuntimeFault.ARRAY_BOUNDS,boundsFailure(length,convertedIndex.facts),indexCheck,()->{
                        RuntimeTypeRelations.Relation relation=domain.arrayStorePacket(assignment,array.origin,value);
                        return checkedValue(site,RuntimeFault.ARRAY_STORE,relationFailure(relation),()->{
                            EvaluatedValue<V> stored=domain.arrayAssignPacket(assignment,array.origin,index,value,relation);return halted()?EvaluatedValue.unknown():stored;
                        });
                    }));
                }));}));});}
            if(target instanceof MemberSelectTree){MemberSelectTree member=(MemberSelectTree)target;if(!domain.fieldAssignmentSupported(member))return unresolved(site,Unresolved.EXPRESSION);return child(member.getExpression(),depth+1,receiver->{FaultConstraint receiverCheck=domain.captureConstraint(FaultConstraint.reference(member.getExpression()));return child(assignment.getExpression(),depth+1,value->then(()->assignmentConversion(assignment.getExpression(),domain.assignmentType(member),value),converted->{if(halted())return EvaluatedValue.unknown();return checkedValue(site,RuntimeFault.NULL_RECEIVER,nullFailure(receiver.facts.reference==null?null:receiver.facts.reference.nullness),receiverCheck,()->{if(!domain.fieldWrite(member,receiver.origin,converted))return unresolved(site,Unresolved.EXPRESSION);return converted;});}));});}
            if(!(assignment.getVariable() instanceof IdentifierTree))return unresolved(site,Unresolved.EXPRESSION);return child(assignment.getExpression(),depth+1,value->then(()->assignmentConversion(assignment.getExpression(),domain.assignmentType(target),value),converted->{if(halted())return EvaluatedValue.unknown();V assigned=domain.assign(assignment,converted);return new EvaluatedValue<>(assigned,converted.facts);}));
        }
        if(site instanceof NewClassTree){NewClassTree creation=(NewClassTree)site;if(creation.getEnclosingExpression()!=null)return unresolved(site,Unresolved.EXPRESSION);InvocationPlan plan=domain.prepareConstruction(creation);return operands(creation.getArguments(),depth+1,0,Collections.emptyList(),args->{EvaluatedValue<V> result=domain.constructPacket(creation,args,plan);List<ExpressionFlow.BranchValue<FlowPath<V>,V>> exits=domain.takeExits();if(!exits.isEmpty())throw new Split(exits,unresolvedTransfers);return halted()?EvaluatedValue.unknown():result;},plan.operandTypes);}
        if(!(site instanceof MethodInvocationTree))return unresolved(site,Unresolved.EXPRESSION);
        MethodInvocationTree call=(MethodInvocationTree)site;
        InvocationPlan plan=domain.prepareInvocation(call);
        if(call.getMethodSelect() instanceof MemberSelectTree){ExpressionTree receiver=((MemberSelectTree)call.getMethodSelect()).getExpression(),direct=PathValueSemantics.unwrap(receiver);V before=direct instanceof IdentifierTree?domain.read(((IdentifierTree)direct).getName()):null;Boolean nullInstance=direct instanceof IdentifierTree&&instance(call,direct,plan)&&!"this".equals(direct.toString())&&!"super".equals(direct.toString())?nullFailure(referenceNullness(domain.facts(direct,before))):Boolean.FALSE;FaultConstraint receiverCheck=domain.captureConstraint(FaultConstraint.reference(direct));
            if(receiver instanceof ParenthesizedTree&&direct instanceof IdentifierTree)return invoke(call,depth,before,before,null,nullInstance,receiverCheck,plan);
            if(receiver instanceof MethodInvocationTree){F factory=domain.factory(call,receiver);if(factory!=null)return invoke(call,depth,before,null,factory,Boolean.FALSE,null,plan);}
            if(receiver instanceof IdentifierTree)return invoke(call,depth,before,null,null,nullInstance,receiverCheck,plan);
            // All other receivers share the evaluation continuation. A null
            // receiver faults only after arguments, and only for instance calls.
            return child(receiver,depth+1,v->{
                boolean instance=instance(call,direct,plan);
                if(v.origin==null&&v.facts.reference==null&&receiver instanceof MethodInvocationTree)domain.unknownReceiver(receiver);
                return invoke(call,depth,before,v.origin,null,instance?nullFailure(referenceNullness(v.facts)):Boolean.FALSE,domain.captureConstraint(FaultConstraint.reference(direct)),plan);
            });
        }
        return invoke(call,depth,null,null,null,false,null,plan);
    }
    /** 평가된 피연산자 값과 관측 버전으로 비교하고 표현식을 다시 읽지 않는다. */
    private EvaluatedValue<V> compare(BinaryTree site,EvaluatedValue<V> left,EvaluatedValue<V> right,boolean unboxed){
        Tree.Kind kind=site.getKind();
        ValueFacts facts=ValueFacts.comparison(kind,left.facts,right.facts);
        if(facts.flag==null&&!unboxed&&(kind==Tree.Kind.EQUAL_TO||kind==Tree.Kind.NOT_EQUAL_TO)){
            if(left.facts.reference!=ReferenceValue.NULL&&right.facts.reference!=ReferenceValue.NULL){
                Boolean same=domain.referenceEquality(left.origin,right.origin);
                if(same!=null)facts=BooleanSemantics.result(kind==Tree.Kind.EQUAL_TO?same:!same);
            }else{
                ExpressionTree operand=PathValueSemantics.nullableReference(site);
                if(operand!=null){
                    FaultConstraint reference=domain.captureConstraint(FaultConstraint.reference(operand));
                    List<ExpressionFlow.BranchValue<FlowPath<V>,V>> exits=domain.referenceComparison(site,reference);
                    if(exits!=null)return branch(exits);
                }
            }
        }
        return new EvaluatedValue<>(null,facts);
    }
    private boolean instance(MethodInvocationTree site,ExpressionTree receiver,InvocationPlan plan){
        return plan.instance!=null?plan.instance:domain.instanceCall(site,receiver);
    }
    private static ReferenceValue.Nullness referenceNullness(ValueFacts facts){return facts.reference==null?null:facts.reference.nullness;}
    private EvaluatedValue<V> invoke(MethodInvocationTree call,int depth,V before,V origin,F factory,Boolean nullInstance,FaultConstraint receiverCheck,InvocationPlan plan){
        if(halted())return EvaluatedValue.unknown();List<String> targetTypes=plan.operandTypes;
        RuntimeReceiverGuard.Snapshot snapshot=call.getMethodSelect() instanceof MemberSelectTree?domain.captureReceiver(((MemberSelectTree)call.getMethodSelect()).getExpression()):null;
        return operands(call.getArguments(),depth+1,0,Collections.emptyList(),args->{
            return checkedValue(call,RuntimeFault.NULL_RECEIVER,nullInstance,receiverCheck,()->{
                List<ValueFacts> facts=new ArrayList<>(args.size());List<ArgumentBinding> bindings=new ArrayList<>(args.size());for(EvaluatedValue<V> value:args){facts.add(value.facts);bindings.add(value.argumentBinding);}
                EvaluatedValue<V> result=domain.invokePacket(call,new CallOperands<>(before,origin,factory,origins(args),facts,plan,snapshot,bindings));List<ExpressionFlow.BranchValue<FlowPath<V>,V>> exits=domain.takeExits();if(!exits.isEmpty())throw new Split(exits,unresolvedTransfers);return halted()?EvaluatedValue.unknown():result;
            });
        },targetTypes);
    }
    private EvaluatedValue<V> dimensions(NewArrayTree array,int depth,int start,List<Integer> prefix,long transfers,long effects){
        List<Integer> values=new ArrayList<>(prefix);
        for(int i=start;i<array.getDimensions().size();i++){EvaluatedValue<V> value;final ExpressionTree site=array.getDimensions().get(i);
            try{value=then(()->evaluate(site,depth+1),v->halted()?EvaluatedValue.unknown():unbox(site,v));}catch(Split split){final int next=i+1;final List<Integer> snapshot=new ArrayList<>(values);split.append((EvaluatedValue<V> v)->{if(halted())return EvaluatedValue.unknown();if(unresolvedTransfers!=transfers||domain.unresolvedEffectEpoch()!=effects)return unresolved(array,Unresolved.ARRAY_SHAPE);List<Integer> resumed=new ArrayList<>(snapshot);resumed.add(IntegralSemantics.exact(v.facts));return dimensions(array,depth,next,resumed,transfers,effects);});throw split;}
            if(halted())return EvaluatedValue.unknown();if(unresolvedTransfers!=transfers||domain.unresolvedEffectEpoch()!=effects)return unresolved(array,Unresolved.ARRAY_SHAPE);values.add(IntegralSemantics.exact(value.facts));
        }
        Boolean negative=Boolean.FALSE;for(Integer dimension:values){if(dimension!=null&&dimension<0){negative=true;break;}if(dimension==null)negative=null;}
        return checkedValue(array,RuntimeFault.NEGATIVE_ARRAY_SIZE,negative,()->{ArrayPlan plan=domain.arrayPlan(array,Collections.unmodifiableList(values));if(plan==null)return unresolved(array,Unresolved.ARRAY_SHAPE);return initializers(array,plan,depth,0,Collections.emptyMap(),transfers,effects);});
    }
    private EvaluatedValue<V> initializers(NewArrayTree array,ArrayPlan plan,int depth,int start,Map<String,EvaluatedValue<V>> prefix,long transfers,long effects){
        List<? extends ExpressionTree> sites=array.getInitializers();Map<String,EvaluatedValue<V>> slots=new LinkedHashMap<>(prefix);
        if(sites!=null)for(int i=start;i<sites.size();i++){ExpressionTree site=sites.get(i);domain.prepareArrayElement(plan,site);EvaluatedValue<V> value;
            try{value=then(()->evaluate(site,depth+1),v->halted()?EvaluatedValue.unknown():assignmentConversion(site,plan.element,v));}catch(Split split){final int index=i;final Map<String,EvaluatedValue<V>> snapshot=new LinkedHashMap<>(slots);split.append((EvaluatedValue<V> v)->{if(halted())return EvaluatedValue.unknown();if(unresolvedTransfers!=transfers||domain.unresolvedEffectEpoch()!=effects||v.origin!=null&&!domain.compatibleElement(plan,v.origin))return unresolved(array,Unresolved.ARRAY_ELEMENT);Map<String,EvaluatedValue<V>> resumed=new LinkedHashMap<>(snapshot);resumed.put(Integer.toString(index),v);return initializers(array,plan,depth,index+1,resumed,transfers,effects);});throw split;}
            if(halted())return EvaluatedValue.unknown();if(unresolvedTransfers!=transfers||domain.unresolvedEffectEpoch()!=effects||value.origin!=null&&!domain.compatibleElement(plan,value.origin))return unresolved(array,Unresolved.ARRAY_ELEMENT);slots.put(Integer.toString(i),value);
        }
        EvaluatedValue<V> result=domain.arrayPacket(array,plan,slots);return halted()?EvaluatedValue.unknown():result;
    }
    /** Captured writable location and its pre-RHS value. Both normal and
     * abrupt execution use the same captured receiver/index; never evaluate twice. */
    private static final class ScalarLocation<V> {
        final String type; final EvaluatedValue<V> before; final Function<EvaluatedValue<V>,Boolean> write;
        ScalarLocation(String type,EvaluatedValue<V> before,Function<EvaluatedValue<V>,Boolean> write){this.type=type;this.before=before;this.write=write;}
    }
    private ScalarLocation<V> scalarLocation(ExpressionTree site,ExpressionTree target,int depth){
        if(target instanceof IdentifierTree){String name=target.toString();return then(()->evaluate(target,depth+1),before->halted()?null:new ScalarLocation<>(domain.localScalarType(name),before,value->domain.writeScalar(site,name,value)));}
        String type=domain.heapScalarType(target);if(!NumericSemantics.scalar(type)||!domain.begin(depth+1))return null;
        if(target instanceof ArrayAccessTree){ArrayAccessTree access=(ArrayAccessTree)target;return then(()->evaluate(access.getExpression(),depth+1),array->{
            if(halted())return null;ReferenceValue.Nullness ref=array.facts.reference!=null?array.facts.reference.nullness:domain.arrayNullness(access.getExpression(),array.origin);Integer length=domain.arrayLength(array.origin);FaultConstraint receiverCheck=domain.captureConstraint(FaultConstraint.reference(access.getExpression()));
            return then(()->evaluate(access.getIndex(),depth+1),indexPacket->then(()->halted()?EvaluatedValue.unknown():unbox(access.getIndex(),indexPacket),convertedIndex->{if(halted())return null;Integer index=IntegralSemantics.exact(convertedIndex.facts);
                return checked(site,RuntimeFault.NULL_ARRAY,nullFailure(ref),receiverCheck,()->checked(site,RuntimeFault.ARRAY_BOUNDS,boundsFailure(length,convertedIndex.facts),domain.captureConstraint(FaultConstraint.bounds(access.getIndex(),length)),()->{
                    if(length==null||index==null)return null;EvaluatedValue<V> before=domain.arrayAccessPacket(access,array.origin,index);return halted()?null:new ScalarLocation<>(type,before,value->domain.arrayScalarWrite(site,array.origin,index,value));
                }));
            }));});}
        if(target instanceof MemberSelectTree){MemberSelectTree member=(MemberSelectTree)target;if(!domain.fieldAssignmentSupported(member))return null;return then(()->evaluate(member.getExpression(),depth+1),object->{if(halted())return null;return checked(site,RuntimeFault.NULL_RECEIVER,nullFailure(referenceNullness(object.facts)),domain.captureConstraint(FaultConstraint.reference(member.getExpression())),()->{if(object.origin==null)return null;EvaluatedValue<V> before=domain.memberPacket(member,object.origin);return halted()?null:new ScalarLocation<>(type,before,value->domain.fieldWrite(member,object.origin,value));});});}return null;
    }
    private EvaluatedValue<V> updateScalar(ExpressionTree site,int depth){return then(()->scalarLocation(site,IntegralSemantics.updateOperand(site),depth),location->{
        if(halted())return EvaluatedValue.unknown();if(location==null)return unresolved(site,Unresolved.EXPRESSION);Tree.Kind kind=site instanceof CompoundAssignmentTree?IntegralSemantics.compound(site.getKind()):Tree.Kind.PLUS;String promoted=NumericSemantics.promote(kind,location.type,site instanceof CompoundAssignmentTree?domain.numericType(((CompoundAssignmentTree)site).getExpression()):"int");
        Function<EvaluatedValue<V>,EvaluatedValue<V>> finish=raw->then(()->halted()?EvaluatedValue.<V>unknown():site instanceof CompoundAssignmentTree?unbox(((CompoundAssignmentTree)site).getExpression(),raw):raw,right->{
            if(halted())return EvaluatedValue.unknown();
            return then(()->"boolean".equals(location.type)?new EvaluatedValue<>(domain.booleanResult(site,location.before.origin,right.origin),BooleanSemantics.calculate(kind,location.before.facts,right.facts)):numericOperation(site,kind,location.before,right,promoted),result->{
                if(halted())return EvaluatedValue.unknown();
                if(NumericSemantics.numeric(location.type)&&!location.type.equals(promoted))result=new EvaluatedValue<>(domain.integralStorage(site,location.type,result.origin),NumericSemantics.convert(location.type,result.facts));
                if(!location.write.apply(result))return unresolved(site,Unresolved.EXPRESSION);
                return IntegralSemantics.postfix(site.getKind())?location.before:result;
            });
        });
        return site instanceof CompoundAssignmentTree?child(((CompoundAssignmentTree)site).getExpression(),depth+1,finish):finish.apply(new EvaluatedValue<>(null,IntegralSemantics.result(IntegralSemantics.step(site.getKind()))));
    });}
    private EvaluatedValue<V> numericOperation(ExpressionTree site,Tree.Kind kind,EvaluatedValue<V> left,EvaluatedValue<V> right,String type){
        if(type==null)return unresolved(site,Unresolved.EXPRESSION);
        Long divisor=IntegralSemantics.exactLong(right.facts);
        boolean integralDivision=!NumericSemantics.floating(type)&&(kind==Tree.Kind.DIVIDE||kind==Tree.Kind.REMAINDER);
        if(integralDivision&&divisor!=null&&divisor==0)return fault(site,RuntimeFault.ARITHMETIC);
        EvaluatedValue<V> normal=new EvaluatedValue<>(domain.integralResult(site,type,left.origin,right.origin),NumericSemantics.calculate(kind,left.facts,right.facts,type).typed(type));
        if(integralDivision&&divisor==null&&(right.facts.integer==null||right.facts.integer.contains(0))){
            List<ExpressionFlow.BranchValue<FlowPath<V>,V>> exits=domain.implicitFault(site,RuntimeFault.ARITHMETIC,normal,domain.captureConstraint(FaultConstraint.divisor(site instanceof BinaryTree?((BinaryTree)site).getRightOperand():site instanceof CompoundAssignmentTree?((CompoundAssignmentTree)site).getExpression():null)));
            if(exits!=null)return branch(exits);
            domain.uncertainArithmetic(site);
        }
        return normal;
    }
}

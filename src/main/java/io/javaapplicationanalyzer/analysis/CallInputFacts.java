package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;
import java.util.*;

/** Immutable scalar/reference input bindings for one resolved invocation.
 * No request classification or framework contract. Facts are captured only
 * at the operand evaluation boundary before subsequent effects. */
final class CallInputFacts {
    static final CallInputFacts EMPTY=new CallInputFacts(Collections.emptyMap(),Collections.emptyMap(),Collections.emptyMap(),Collections.emptyMap(),Collections.emptyMap(),Collections.emptyMap(),false);
    final Map<String,Boolean> flags;
    final Map<String,IntegralRange> numbers;
    final Map<String,ReferenceValue> references;
    final Map<String,Number> floating;
    final Map<String,ExceptionOutcome> exceptions;
    final Map<String,ScalarConversion.Box> boxes;
    final Map<String,Object> runtimeTypes;
    final boolean complete;
    private CallInputFacts(Map<String,Boolean> flags,Map<String,IntegralRange> numbers,Map<String,ReferenceValue> references,Map<String,Number> floating,Map<String,ExceptionOutcome> exceptions,Map<String,ScalarConversion.Box> boxes,boolean complete){
        this(flags,numbers,references,floating,exceptions,boxes,complete,Collections.emptyMap());
    }
    private CallInputFacts(Map<String,Boolean> flags,Map<String,IntegralRange> numbers,Map<String,ReferenceValue> references,Map<String,Number> floating,Map<String,ExceptionOutcome> exceptions,Map<String,ScalarConversion.Box> boxes,boolean complete,Map<String,Object> runtimeTypes){
        this.runtimeTypes=Collections.unmodifiableMap(new LinkedHashMap<>(runtimeTypes));
        this.flags=Collections.unmodifiableMap(flags);this.numbers=Collections.unmodifiableMap(numbers);
        this.references=Collections.unmodifiableMap(references);this.floating=Collections.unmodifiableMap(floating);this.exceptions=Collections.unmodifiableMap(exceptions);this.boxes=Collections.unmodifiableMap(boxes);this.complete=complete;
    }
    void seed(FlowPath<?> path,Set<String> stable){
        path.booleans.putAll(flags);path.domain=BooleanPathDomain.create(stable,flags);
        path.numbers.putAll(numbers);path.referenceFacts.putAll(references);path.floating.putAll(floating);path.exceptions.putAll(exceptions);path.boxes.putAll(boxes);path.runtimeTypes.putAll(runtimeTypes);
    }
    @Override public boolean equals(Object o){if(!(o instanceof CallInputFacts))return false;CallInputFacts other=(CallInputFacts)o;return complete==other.complete&&flags.equals(other.flags)&&numbers.equals(other.numbers)&&references.equals(other.references)&&floating.equals(other.floating)&&exceptions.equals(other.exceptions)&&boxes.equals(other.boxes)&&runtimeTypes.equals(other.runtimeTypes);}
    @Override public int hashCode(){return Objects.hash(flags,numbers,references,floating,exceptions,boxes,runtimeTypes,complete);}
    /** A later nontrivial argument may mutate an earlier local binding. */
    static boolean[] stableSuffix(List<? extends ExpressionTree> arguments){
        boolean[] stable=new boolean[arguments.size()];boolean safe=true;
        for(int i=arguments.size()-1;i>=0;i--){stable[i]=safe;ExpressionTree argument=arguments.get(i);safe&=argument instanceof IdentifierTree||argument instanceof LiteralTree;}
        return stable;
    }
    CallInputFacts withRuntimeTypes(List<? extends VariableTree> formals,List<? extends ExpressionTree> arguments,FlowPath<?> caller){
        if(formals.size()!=arguments.size())return this;
        return withRuntimeTypes(formals,arguments,caller,formals.size());
    }
    CallInputFacts withRuntimeTypes(List<? extends VariableTree> formals,List<? extends ExpressionTree> arguments,FlowPath<?> caller,int directFormals){
        return withRuntimeTypes(formals,arguments,caller,directFormals,Collections.emptyList());
    }
    CallInputFacts withRuntimeTypes(List<? extends VariableTree> formals,List<? extends ExpressionTree> arguments,FlowPath<?> caller,int directFormals,List<ArgumentBinding> snapshots){
        if(caller==null||directFormals<0||directFormals>formals.size()||directFormals>arguments.size())return this;
        if(snapshots.size()==arguments.size()){
            Map<String,Object> types=new LinkedHashMap<>();
            for(int i=0;i<directFormals;i++){
                VariableTree formal=formals.get(i);String name=formal.getName();ArgumentBinding binding=snapshots.get(i);
                if(binding!=null&&binding.runtimeType!=null&&formal.getType()!=null&&!primitive(formal.getType().toString())&&!flags.containsKey(name)&&!numbers.containsKey(name)&&!floating.containsKey(name))types.put(name,binding.runtimeType);
            }
            return types.isEmpty()?this:new CallInputFacts(flags,numbers,references,floating,exceptions,boxes,complete,types);
        }
        Map<String,Object> types=new LinkedHashMap<>();boolean[] suffix=stableSuffix(arguments);
        for(int i=0;i<directFormals;i++)if(suffix[i]){
            String name=RuntimeReceiverGuard.stableBinding(caller,arguments.get(i));Object type=name==null?null:caller.runtimeTypes.get(name);
            VariableTree formal=formals.get(i);String key=formal.getName();
            if(type!=null&&formal.getType()!=null&&!primitive(formal.getType().toString())&&!flags.containsKey(key)&&!numbers.containsKey(key)&&!floating.containsKey(key))types.put(key,type);
        }
        return types.isEmpty()?this:new CallInputFacts(flags,numbers,references,floating,exceptions,boxes,complete,types);
    }
    private static boolean primitive(String type){return type.matches("boolean|byte|short|char|int|long|float|double");}
    /** Map already captured facts to formal bindings; never re-read caller AST/state. */
    static <V> CallInputFacts capture(List<? extends VariableTree> formals,List<V> evaluated,List<ValueFacts> captured,Set<String> boundOrigins,Set<String> formalStable){
        return capture(formals,evaluated,captured,boundOrigins,formalStable,java.util.function.Function.identity());
    }
    static <V> CallInputFacts capture(List<? extends VariableTree> formals,List<V> evaluated,List<ValueFacts> captured,Set<String> boundOrigins,Set<String> formalStable,java.util.function.Function<String,String> typeResolver){
        return capture(formals,evaluated,captured,boundOrigins,formalStable,typeResolver,Collections.emptyList());
    }
    static <V> CallInputFacts capture(List<? extends VariableTree> formals,List<V> evaluated,List<ValueFacts> captured,Set<String> boundOrigins,
            Set<String> formalStable,java.util.function.Function<String,String> typeResolver,List<ArgumentBinding> localBindings){
        if(formals.size()!=evaluated.size()||formals.size()!=captured.size())return EMPTY;
        Map<String,Boolean> flags=new HashMap<>();Map<String,IntegralRange> numbers=new HashMap<>();Map<String,ReferenceValue> references=new HashMap<>();Map<String,Number> floating=new HashMap<>();Map<String,ExceptionOutcome> exceptions=new HashMap<>();Map<String,ScalarConversion.Box> boxes=new HashMap<>();boolean complete=true;
        for(int i=0;i<formals.size();i++){
            VariableTree parameter=formals.get(i);String name=parameter.getName(),type=parameter.getType()==null?"":typeResolver.apply(parameter.getType().toString());
            if(type==null||type.startsWith("<")){complete=false;continue;}
            ValueFacts input=captured.get(i),fact=ValueFacts.stored(type,input);Boolean flag=null;IntegralRange range=null;ReferenceValue ref=null;
            if("boolean".equals(type)){
                flag=fact.flag;if(flag!=null)flags.put(name,flag);
            }else if(IntegralSemantics.integralType(type)){
                range=IntegralSemantics.within(type,fact.integer);if(range!=null)numbers.put(name,range);
            }else if(NumericSemantics.floating(type)){
                Number n=NumericSemantics.convert(type,fact).floating;if(n!=null)floating.put(name,n);
            }else if(!primitive(type)&&!type.isEmpty()){
                ref=fact.reference;if(ref!=null)references.put(name,ref);if(fact.exception!=null)exceptions.put(name,fact.exception);if(fact.box!=null)boxes.put(name,fact.box);
            }
            if(boundOrigins.contains(name))continue;
            // An evaluated primitive with an unknown value still binds a complete scalar domain.
            boolean scalar=primitive(type)&&type.equals(input.primitiveType);
            ArgumentBinding local=i<localBindings.size()?localBindings.get(i):null;
            boolean referenceDomain=!primitive(type)&&local!=null&&!local.declaredType.isEmpty()
                    &&!primitive(local.declaredType)&&!local.declaredType.startsWith("<");
            if(evaluated.get(i)!=null||!scalar&&!referenceDomain&&!input.literal&&flag==null&&(range==null||range.lower!=range.upper)
                    &&ref!=ReferenceValue.NULL&&ref!=ReferenceValue.NULLABLE&&!floating.containsKey(name)&&!exceptions.containsKey(name)&&!boxes.containsKey(name))complete=false;
        }
        return new CallInputFacts(flags,numbers,references,floating,exceptions,boxes,complete);
    }
}

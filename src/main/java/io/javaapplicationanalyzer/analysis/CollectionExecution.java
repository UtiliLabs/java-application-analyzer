package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;
import java.util.*;
import java.util.function.Predicate;

/** Shared transfer for the supported locally allocated ArrayList and HashMap
 * subset. No provenance classification, framework model or report dependency.
 * A missing proof never becomes an empty collection or a safe return. */
final class CollectionExecution {
    private CollectionExecution(){}
    enum Operation { NEW_LIST, NEW_MAP, LIST_ADD, LIST_GET, LIST_SET, LIST_SIZE, LIST_EMPTY,
        MAP_GET, MAP_PUT, MAP_CONTAINS, MAP_SIZE, MAP_EMPTY }
    private static final Set<String> METHODS=new HashSet<>(Arrays.asList("get","add","put","set","size","isEmpty","containsKey"));
    static boolean possibleMethod(String name){return METHODS.contains(name);}

    static Operation construction(String concrete,String target,int arity){
        if(arity!=0||elementType(target)==null)return null;
        if(concrete.equals("java.util.ArrayList")&&target.startsWith("java.util.List<"))return Operation.NEW_LIST;
        if(concrete.equals("java.util.HashMap")&&target.startsWith("java.util.Map<"))return Operation.NEW_MAP;
        return null;
    }
    static Operation operation(String type,String name,int count){
        if(elementType(type)==null)return null;
        if(type.startsWith("java.util.List<")){
            if(count==1&&name.equals("add"))return Operation.LIST_ADD;
            if(count==1&&name.equals("get"))return Operation.LIST_GET;
            if(count==2&&name.equals("set"))return Operation.LIST_SET;
            if(count==0&&name.equals("size"))return Operation.LIST_SIZE;
            if(count==0&&name.equals("isEmpty"))return Operation.LIST_EMPTY;
        }else{
            if(count==1&&name.equals("get"))return Operation.MAP_GET;
            if(count==1&&name.equals("containsKey"))return Operation.MAP_CONTAINS;
            if(count==2&&name.equals("put"))return Operation.MAP_PUT;
            if(count==0&&name.equals("size"))return Operation.MAP_SIZE;
            if(count==0&&name.equals("isEmpty"))return Operation.MAP_EMPTY;
        }
        return null;
    }
    static String returnType(Operation operation,String receiver){
        switch(operation){
            case LIST_ADD:case LIST_EMPTY:case MAP_EMPTY:case MAP_CONTAINS:return "boolean";
            case LIST_SIZE:case MAP_SIZE:return "int";
            default:return elementType(receiver);
        }
    }
    static String elementType(String type){
        if(type==null)return null;List<String> args=DeclaredTypeResolver.typeArguments(type);
        if(args==null)return null;
        if(type.startsWith("java.util.List<")&&args.size()==1)return args.get(0);
        if(type.startsWith("java.util.Map<")&&args.size()==2&&"java.lang.String".equals(args.get(0)))return args.get(1);
        return null;
    }
    static final class Result<V>{
        final EvaluatedValue<V> value;final String fault;
        Result(EvaluatedValue<V> value,String fault){this.value=value;this.fault=fault;}
    }
    private static <V> Result<V> result(V value,ValueFacts facts){return new Result<>(new EvaluatedValue<>(value,facts),null);}
    private static <V> Result<V> result(EvaluatedValue<V> value){return new Result<>(value,null);}
    private static <V> Result<V> bool(boolean value){return result(null,new ValueFacts(false,null,ReferenceValue.NON_NULL,value));}
    private static <V> Result<V> nil(){return result(null,new ValueFacts(false,null,ReferenceValue.NULL,null));}
    static <V> Result<V> invoke(ExecutionContext<V> context,V receiver,Object identity,String type,String declared,String name,Operation selected,
            List<? extends ExpressionTree> sites,List<V> args,List<ValueFacts> facts,Predicate<V> compatible){
        if(context.currentPath==null||selected==null||args.size()!=sites.size()||facts.size()!=args.size()
                ||operation(type,name,args.size())!=selected)return null;
        boolean list=type.startsWith("java.util.List<");String expected=list?"java.util.List":"java.util.Map";
        if(!expected.equals(TypeEnvironment.raw(declared)))return null;
        IdentityHeap<V>.Roots heap=context.currentPath.values;Set<String> members=heap.knownSlots(identity);if(members==null)return null;
        if(list){for(int i=0;i<members.size();i++)if(!members.contains("L:"+i))return null;}
        if(args.isEmpty()&&name.equals("size"))return result(null,new ValueFacts(false,new IntegralRange(members.size(),members.size()),ReferenceValue.NON_NULL,null).typed("int"));
        if(args.isEmpty()&&name.equals("isEmpty"))return bool(members.isEmpty());
        String key;int write=-1;
        if(list&&name.equals("add")&&args.size()==1){key="L:"+members.size();write=0;}
        else if(list&&(name.equals("get")&&args.size()==1||name.equals("set")&&args.size()==2)){
            Integer index=IntegralSemantics.exact(facts.get(0));if(index==null)return null;
            if(index<0||index>=members.size())return new Result<>(EvaluatedValue.unknown(),"java.lang.IndexOutOfBoundsException");
            key="L:"+index;if(args.size()==2)write=1;
        }else if(!list&&(name.equals("get")&&args.size()==1||name.equals("containsKey")&&args.size()==1||name.equals("put")&&args.size()==2)){
            ExpressionTree first=PathValueSemantics.unwrap(sites.get(0));Object literal=first instanceof LiteralTree?((LiteralTree)first).getValue():null;
            if(!(literal instanceof String)||((String)literal).length()>256)return null;
            key="M:"+literal;if(name.equals("containsKey"))return bool(members.contains(key));if(args.size()==2)write=1;
        }else return null;
        Result<V> previous=members.contains(key)?result(heap.slotPacket(identity,key)):nil();
        if(write<0)return previous;
        if(!members.contains(key)&&members.size()>=128)return null;
        EvaluatedValue<V> payload=new EvaluatedValue<>(args.get(write),facts.get(write));
        // 선언 변환을 통과하고 평가가 끝난 인자는 구체 값이 없어도 한 슬롯을 차지한다.
        if(!SlotExecution.known(payload))payload=new EvaluatedValue<>(null,ValueFacts.NULLABLE_REFERENCE);
        if(SlotExecution.write(context,heap,receiver,key,elementType(type),payload,compatible)==null)return null;
        return list&&name.equals("add")?bool(true):previous;
    }
}

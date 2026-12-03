package io.javaapplicationanalyzer.analysis;

import java.util.*;

/** 객체 및 배열 할당에 사용하는 Java 기본값. 초기화 실행은 AllocationExecution이 담당한다. */
final class AllocationTransfer {
    private AllocationTransfer(){}
    static ValueFacts defaultValue(String type){
        if("boolean".equals(type))return new ValueFacts(false,null,ReferenceValue.NON_NULL,false);
        if("float".equals(type))return NumericSemantics.floatingResult(0.0f);
        if("double".equals(type))return NumericSemantics.floatingResult(0.0d);
        if(NumericSemantics.numeric(type))return ValueFacts.stored(type,IntegralSemantics.result(0));
        return RuntimeTypeRelations.primitive(type)?ValueFacts.UNKNOWN:new ValueFacts(false,null,ReferenceValue.NULL,null);
    }

    /** 배열 기술자의 생성만 값 도메인에 맡기고 슬롯과 기본값을 한 Heap 버전으로 게시한다. */
    interface ArrayValue<V>{
        V create(int length,Map<String,V> origins);
    }

    static <V> EvaluatedValue<V> allocateArray(ExecutionContext<V> context,String type,int length,
            Map<String,EvaluatedValue<V>> packets,boolean defaults,ArrayValue<V> array){
        if(length<0||length>256||context.currentPath==null)return EvaluatedValue.unknown();
        Map<String,V> origins=new LinkedHashMap<>();
        Map<String,ValueFacts> facts=new LinkedHashMap<>();
        if(defaults){
            ValueFacts initial=defaultValue(type);
            if(!ValueFacts.UNKNOWN.equals(initial))
                for(int i=0;i<length;i++)facts.put(Integer.toString(i),initial);
        }
        for(Map.Entry<String,EvaluatedValue<V>> entry:packets.entrySet()){
            EvaluatedValue<V> packet=entry.getValue();
            if(packet.origin!=null)origins.put(entry.getKey(),packet.origin);
            ValueFacts fact=ValueFacts.stored(type,packet.facts);
            if(!ValueFacts.UNKNOWN.equals(fact))facts.put(entry.getKey(),fact);
        }
        V value=array.create(length,origins);
        if(!context.currentPath.values.register(value,facts)){
            context.currentPath.abort();context.unknownEffect();return EvaluatedValue.unknown();
        }
        return new EvaluatedValue<>(value,new ValueFacts(false,null,ReferenceValue.NON_NULL,null));
    }
}

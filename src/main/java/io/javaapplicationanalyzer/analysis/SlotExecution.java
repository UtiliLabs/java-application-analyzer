package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.syntax.Syntax.Modifier;
import java.util.Map;
import java.util.function.Predicate;

/** Common typed slot write boundary. A missing origin must not be interpreted
 * as a proven clean stored value. All domains use the same fact conversion
 * and the same atomic heap/effect publication. */
final class SlotExecution {
    private SlotExecution(){}
    static <V> boolean known(EvaluatedValue<V> packet){
        return packet!=null&&(packet.origin!=null||!ValueFacts.UNKNOWN.equals(packet.facts));
    }
    static <V> EvaluatedValue<V> write(ExecutionContext<V> context,Map<String,V> roots,V receiver,String member,
            String declared,EvaluatedValue<V> packet,Predicate<V> compatible){
        if(receiver==null||member==null||declared==null||!known(packet)||packet.origin!=null&&!compatible.test(packet.origin))return null;
        ValueFacts facts=ValueFacts.stored(declared,packet.facts);
        if(packet.origin==null&&ValueFacts.UNKNOWN.equals(facts))return null;
        return context.writeSlot(roots,receiver,member,packet.origin,facts)?new EvaluatedValue<>(packet.origin,facts):null;
    }
    /** 이미 존재하는 필드나 배열 슬롯은 RHS가 미확정이어도 대입으로 이전 근거를 잃는다. */
    static <V> EvaluatedValue<V> replace(ExecutionContext<V> context,Map<String,V> roots,V receiver,String member,
            String declared,EvaluatedValue<V> packet,Predicate<V> compatible){
        if(receiver!=null&&member!=null&&declared!=null&&packet!=null&&!known(packet)){
            // 대입 대상은 확정되었다. 이전 값과 해당 별칭의 슬롯 사실을 지우고 다른 슬롯은 보존한다.
            context.markUncertain();
            return context.writeSlot(roots,receiver,member,null,ValueFacts.UNKNOWN)?EvaluatedValue.unknown():null;
        }
        return write(context,roots,receiver,member,declared,packet,compatible);
    }
    static <V> EvaluatedValue<V> field(ExecutionContext<V> context,Map<String,V> roots,V receiver,ObjectLayoutIndex.Slot slot,
            boolean initializing,String declared,EvaluatedValue<V> packet,Predicate<V> compatible){
        if(slot==null||!initializing&&slot.declaration.getModifiers().getFlags().contains(Modifier.FINAL))return null;
        return replace(context,roots,receiver,slot.key,declared,packet,compatible);
    }
    /** 수신자 identity가 미확정이어도 정상 실행은 계속하고 겹치는 외부 슬롯의 근거는 폐기한다. */
    static <V> void unknownFieldWrite(ExecutionContext<V> context,ObjectLayoutIndex.Slot slot){
        context.markUncertain();
        context.unknownEffect();
        FlowPath<V> path=context.currentPath;
        if(path!=null&&!path.values.forgetExternalSlot(slot.key))path.abort();
    }
}

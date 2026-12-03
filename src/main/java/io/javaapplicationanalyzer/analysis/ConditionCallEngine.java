package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.syntax.Syntax.MethodInvocationTree;
import io.javaapplicationanalyzer.analysis.ExpressionFlow.BranchValue;
import io.javaapplicationanalyzer.analysis.ExpressionFlow.ConditionPath;
import java.util.*;
import java.util.function.*;

/** 조건 호출의 결과 및 예외를 공통 경로 계약으로 분리한다. 선언의 적합성만 도메인에서 공급한다. */
final class ConditionCallEngine {
    private ConditionCallEngine() {}
    static <V> List<ConditionPath<FlowPath<V>>> evaluate(MethodInvocationTree call,FlowPath<V> path,ExecutionContext<V> state,String label,
            Function<FlowPath<V>,List<BranchValue<FlowPath<V>,V>>> evaluation,
            Function<BranchValue<FlowPath<V>,V>,List<BranchValue<FlowPath<V>,V>>> conversion,Consumer<String> diagnostic){
        FlowPath<V> input=path.fork(label+" CALL");
        String unresolved=label.startsWith("TERNARY")?"부작용 가능 삼항 조건식 흐름 미해결":"부작용 가능 조건식 흐름 미해결";
        MethodInvocationTree saved=state.conditionTarget;state.conditionTarget=call;
        List<BranchValue<FlowPath<V>,V>> evaluated;
        try{evaluated=evaluation.apply(input);}finally{state.conditionTarget=saved;}
        List<ConditionPath<FlowPath<V>>> result=new ArrayList<>();
        for(BranchValue<FlowPath<V>,V> value:evaluated){
            FlowPath<V> branch=value.path;
            if(branch.terminal()){result.add(new ConditionPath<>(branch,false));continue;}
            if(branch.evaluatedConditionCall!=call||branch.evaluatedConditionType==null){branch.abort();diagnostic.accept(unresolved);result.add(new ConditionPath<>(branch,false));continue;}
            // 호출의 수신자 및 부작용은 호출 실행기의 종료 증거를 사용한다.
            // 정상 반환 뒤에만 언박싱하므로 예외와 조건 라벨이 섞이지 않는다.
            List<BranchValue<FlowPath<V>,V>> convertedValues="boolean".equals(branch.evaluatedConditionType)
                    ?Collections.singletonList(value):conversion.apply(value);
            for(BranchValue<FlowPath<V>,V> converted:convertedValues){
                FlowPath<V> exit=converted.path;
                if(exit.terminal()){result.add(new ConditionPath<>(exit,false));continue;}
                Boolean known=converted.facts==null||converted.facts.flag==null?branch.evaluatedConditionValue:converted.facts.flag;
                if(known==null){exit.guardUnproven=true;diagnostic.accept("조건 호출 반환값 미확인");}
                for(boolean truth:new boolean[]{true,false})if(known==null||known==truth)
                    result.add(new ConditionPath<>(exit.fork(label+(truth?" TRUE":" FALSE")),truth));
            }
        }
        return result;
    }
}

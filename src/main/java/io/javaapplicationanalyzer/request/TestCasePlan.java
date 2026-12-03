package io.javaapplicationanalyzer.request;

import io.javaapplicationanalyzer.analysis.JavaSourceAnalyzer.FieldFact;
import io.javaapplicationanalyzer.analysis.JavaSourceAnalyzer.Row;
import io.javaapplicationanalyzer.model.StableId;
import java.util.*;

/** 실제 선언과 합성 요청을 이용한 수동 테스트 계획. 요청 실행이나 HTTP 결과를 예측하지 않는다. */
public final class TestCasePlan {
    private TestCasePlan() { }

    /** 정상·누락·타입·경계 계획을 각각 안정 식별자로 보존한다. */
    public static void populate(Row row){
        if(!row.get("ROW_TYPE").equals("API"))return;
        for(String text:generate(row.get("ENTRY_ID"),!row.get("POSTMAN_ID").isEmpty(),row.fieldFacts))
            if(!row.items("TEST_CASES").contains(text))row.add("TEST_CASES",text);
    }
    /** Builds a plan from semantic request facts, independent of report rows. */
    public static List<String> generate(String entryId,boolean requestReady,List<FieldFact> fields){
        List<String> result=new ArrayList<>();
        if(requestReady)add(result,entryId,"NORMAL",entryId,"합성 요청을 테스트 주소·인증·업무값 확인 후 호출; 실제 상태 코드·응답·부작용을 점검");
        else add(result,entryId,"NORMAL_UNRESOLVED",entryId,"요청 구성 미해결: 호출 준비 상태의 사유를 확인하고 수동 구성; 실행 가능 여부 미확인");
        Set<String> visited=new HashSet<>();
        for(FieldFact field:fields){
            if(!field.direction.equals("REQ")||!visited.add(field.id))continue;
            String name=field.path.isEmpty()?"요청 본문 전체":field.path;
            String label="["+field.id+"] "+field.location+" / "+name+" / 선언 타입 "+field.type;
            if(field.required.equals("Y")){
                String operation=field.location.equals("path")?"경로 변수 세그먼트 누락 시 라우팅·처리 결과 확인":"해당 입력을 제외한 요청에서 필수값 검증 여부 확인";
                add(result,entryId,"MISSING",field.id,label+" / "+operation+"; 실제 HTTP 코드 미확인");
            }
            if(Arrays.asList("integer","number","boolean").contains(field.wireType))
                add(result,entryId,"TYPE_MISMATCH",field.id,label+" / 선언 타입과 불일치하는 일반 문자열 입력 시 변환 거부·검증 결과 확인; 공격 문자열 또는 실제 비밀값 사용 금지");
            int i=0;
            for(String constraint:field.validations){
                // 복잡한 정규식이나 미해결 제약은 경계값을 자동 추정하지 않는다.
                boolean boundary=constraint.startsWith("Size(")||constraint.contains("(하한=")||constraint.contains("(상한=");
                String action=boundary?"선언 경계 바로 안/밖의 안전한 합성값을 각각 검토":"제약에 맞는 안전한 입력과 위반 입력을 수동 확인";
                add(result,entryId,boundary?"BOUNDARY":"VALIDATION",field.id+":"+(++i),label+" / "+constraint+" / "+action+"; 런타임 검증 활성 여부 미확인");
            }
        }
        return Collections.unmodifiableList(result);
    }

    private static void add(List<String> result,String entryId,String kind,String scope,String description){
        String text=StableId.of("TEST",entryId,kind,scope)+" / "+kind+" / "+description+" / 수동 점검 계획(미실행)";
        if(!result.contains(text))result.add(text);
    }
}

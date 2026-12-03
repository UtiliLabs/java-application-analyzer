package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.config.Settings.ExceptionRule;
import io.javaapplicationanalyzer.model.FindingFact;
import java.util.Set;

/** 예외 대상의 순수 비교. 분석기/보고서/날짜 및 문자열 출력 정책과 독립이다. */
final class PolicyMatcher {
    private PolicyMatcher(){}
    /** API 조건은 연결 범위, 클래스·메서드·파일 조건은 이슈 선언 범위에 적용한다. */
    static boolean matches(ExceptionRule selector,FindingFact finding,String apiId,String method,String path,Set<String> relatedSqlIds){
        return selector.rule.equals(finding.rule)
            && (selector.findingId.isEmpty()||selector.findingId.equals(finding.id))
            && (selector.apiId.isEmpty()||selector.apiId.equals(apiId))
            && (selector.method.isEmpty()||selector.method.equals(method)&&selector.path.equals(path))
            && finding.scope.matches(selector.file,selector.className,selector.methodSignature)
            && (selector.sqlId.isEmpty()||relatedSqlIds.contains(selector.sqlId));
    }
}

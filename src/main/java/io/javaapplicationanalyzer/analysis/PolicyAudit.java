package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.report.Json;

import io.javaapplicationanalyzer.analysis.SecurityRules.PolicyDecision;

import io.javaapplicationanalyzer.config.Settings;
import java.time.LocalDate;
import java.util.*;

/** 프로젝트 단위의 고유 보안 이슈 및 예외 정책 적용 현황. API별 연결 건수와 구분한다. */
final class PolicyAudit {
    private PolicyAudit() { }

    /**
     * 동일 이슈가 여러 분석 범위에 연결되어도 프로젝트 고유 건수는 한 건이다.
     * 하나라도 활성인 범위가 있으면 프로젝트 이슈는 활성 상태로 유지한다.
     * @param decisions 실제 범위별 평가 결과
     * @param settings 유효 정책
     * @param date UTC 평가 일자
     * @param project 통합 보고서 프로젝트 행
     * @return 민감값 없는 기계 판독용 요약
     */
    static Map<String,Object> summarize(List<PolicyDecision> decisions,Settings settings,LocalDate date,SemanticEntry project) {
        Set<String> all=new TreeSet<>(),active=new TreeSet<>(),confirmed=new TreeSet<>(),expired=new TreeSet<>(),conflict=new TreeSet<>(),matched=new TreeSet<>();
        for(PolicyDecision d:decisions){
            all.add(d.findingId);if(d.active)active.add(d.findingId);if(d.confirmed)confirmed.add(d.findingId);
            if(d.expired)expired.add(d.findingId);if(d.conflict)conflict.add(d.findingId);matched.addAll(d.matched);
        }
        Set<String> unmatched=new TreeSet<>(),expiredRules=new TreeSet<>();
        for(Settings.ExceptionRule e:settings.exceptions){
            if(!matched.contains(e.id)){unmatched.add(e.id);project.add("POLICY","예외 "+e.id+" / 미매칭 — 부분 분석에서 적용 근거 없음; 대상 확인");}
            if(e.expired(date))expiredRules.add(e.id);
        }
        Set<String> activeConfirmed=new TreeSet<>(active);activeConfirmed.retainAll(confirmed);
        Set<String> exempt=new TreeSet<>(all);exempt.removeAll(active);
        project.add("POLICY","UTC "+date+" / 프로젝트 고유 이슈 "+all.size()+" / 활성 "+active.size()+" / 활성 확인 "+activeConfirmed.size()+" / 전체 범위 예외 "+exempt.size()+" / 만료 관련 "+expired.size()+" / 충돌 관련 "+conflict.size()+" / 미매칭 예외 "+unmatched.size());
        // 원본 행 및 범위별 상세 내용은 유지한다. 전체 범위가 면제된 경우에만 고유 이슈를 예외로 센다.
        return Json.object("dateUtc",date.toString(),"uniqueIssues",all.size(),"activeIssues",active.size(),"activeConfirmed",activeConfirmed.size(),"activeSuspected",active.size()-activeConfirmed.size(),"fullyExemptIssues",exempt.size(),"expiredRelatedIssues",expired.size(),"conflictingIssues",conflict.size(),"matchedExceptionIds",matched,"unmatchedExceptionIds",unmatched,"expiredExceptionIds",expiredRules);
    }
}

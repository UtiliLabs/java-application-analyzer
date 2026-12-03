package io.javaapplicationanalyzer.model;

/** 호출 후보의 의미 식별자와 근거를 표시 문자열과 분리한 불변 레코드. 실제 런타임 선택은 보장하지 않는다. */
public final class CallFact {
    public final String id,callerId,calleeId,caller,callee,evidence;
    public final Confidence confidence=Confidence.INFERRED;
    public CallFact(String id,String callerId,String calleeId,String caller,String callee,String evidence){this.id=id;this.callerId=callerId;this.calleeId=calleeId;this.caller=caller;this.callee=callee;this.evidence=evidence;}
}

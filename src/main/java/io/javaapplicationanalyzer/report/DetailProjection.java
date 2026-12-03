package io.javaapplicationanalyzer.report;

import io.javaapplicationanalyzer.analysis.JavaSourceAnalyzer.Row;
import io.javaapplicationanalyzer.analysis.SecurityRules;
import io.javaapplicationanalyzer.analysis.JavaSourceAnalyzer.FieldFact;
import io.javaapplicationanalyzer.model.StableId;
import java.util.*;

/**
 * 마스터 레코드의 개별 분석 항목을 상세 시트의 독립 행으로 변환한다.
 * 원문 내 줄바꿈을 자르거나 서로 다른 항목을 임의로 연결하지 않는다.
 * 구조화된 API 필드와 이슈는 동일 ID로 묶으며 나머지는 원래 분석 키를 명시한다.
 */
final class DetailProjection {
    private static final List<String> IDENTITY=Arrays.asList("ROW_TYPE","API_ID","ENTRY_ID","MODULE","NAME_KO","METHOD","PATH");
    private static final List<String> ISSUE_KEYS=Arrays.asList("ISSUES","REASONS","IMPACTS","FIXES","ALTERNATIVES","SAFE_EXAMPLES","CHECKS","STANDARDS","POLICY");
    private DetailProjection() { }

    /** 보고서의 한 행과 원래 마스터 기여값을 함께 보존한다. */
    static final class Detail {
        final String entryId,id,kind,sheet;
        final Map<String,List<String>> source=new LinkedHashMap<>();
        final List<Object> cells;
        Detail(Row row,String sheet,String id,String kind,int width){
            this.entryId=row.get("ENTRY_ID");this.sheet=sheet;this.id=id;this.kind=kind;
            cells=new ArrayList<>(Collections.nCopies(width,""));
            for(int i=0;i<IDENTITY.size();i++)cells.set(i,row.get(IDENTITY.get(i)));
            cells.set(7,kind+" / "+id);
        }
        /** 실제 마스터 원소만 기록한다. 분석 사실을 새로 만들어내지 않는다. */
        void add(String key,String value){source.computeIfAbsent(key,k->new ArrayList<>()).add(value);}
        void display(int index,String value){if(!value.isEmpty())cells.set(index-1,cells.get(index-1).toString().isEmpty()?value:cells.get(index-1)+"\n"+value);}
        Map<String,Object> json(){return Json.object("entryId",entryId,"id",id,"kind",kind,"sheet",sheet,"source",source,"cells",cells);}
    }

    /** 스키마의 각 키가 대응하는 실제 의미의 대표 컬럼을 지정한다. */
    private static int column(String sheet,String key,List<String[]> defs){
        // 복합 헤더에는 여러 의미가 있지만 한 항목을 같은 의미인 것처럼 여러 셀에 복사하지 않는다.
        String order="";
        switch(sheet){
            case "API 상세": order="CATEGORY=9 PURPOSE=10 ENTRY_SOURCE=11 REQ_PARAMS=14 REQ_BODY=14 RESPONSE=14 VALIDATION=17 CLASS_REASON=18 TRANSFORMS=19 STATUS_ERRORS=20 SPEC_DIFF=21 ACCESS_DETAIL=22 CALL_URL=23 CALL_HEADERS=24 CALL_BODY=25 RESPONSE_SAMPLE=26 CURL=27 POSTMAN_ID=28 CALL_READY=29 TEST_CASES=30 EVIDENCE=31 CONFIDENCE=32 DIAGNOSTICS=33";break;
            case "DB·SQL":order="SQL=12 DB_TABLES=9 DB_READ=10 DB_WRITE=10 DB_MAPPING=13 CLASS_REASON=14 TRANSFORMS=15 ISSUES=16 EVIDENCE=17 CONFIDENCE=18 DIAGNOSTICS=19";break;
            case "데이터·호출 흐름":order="DATA_FLOW=10 CALL_PATH=11 TRANSFORMS=12 EXTERNAL=13 OTHER_SINKS=14 EXT_OUT=14 EXT_IN=14 DB_WRITE=14 RESPONSE=14 CLASS_REASON=15 TRANSPORT=17 CONTEXT=18 EVIDENCE=19 CONFIDENCE=20 DIAGNOSTICS=21";break;
            case "보안 진단":order="ISSUES=9 RULE_RESULTS=19 CALL_PATH=11 DATA_FLOW=11 REASONS=12 IMPACTS=13 FIXES=14 ALTERNATIVES=15 SAFE_EXAMPLES=16 CHECKS=17 STANDARDS=18 POLICY=20 OWNER=21 REVIEW_STATUS=22 REVIEW_NOTE=23 EVIDENCE=24 CONFIDENCE=25 DIAGNOSTICS=26";break;
            case "분석 진단":order="DIAGNOSTICS=12 RULE_RESULTS=16 COVERAGE=11 POLICY=13 VERSION=14 CONTEXT=15 STANDARDS=16 PRIORITY=17 EVIDENCE=18 CONFIDENCE=19";break;
            default:throw new IllegalArgumentException("미정의 상세 시트");
        }
        for(String token:order.split(" "))if(token.startsWith(key+"="))return Integer.parseInt(token.substring(key.length()+1));
        for(int i=8;i<defs.size();i++)if(Arrays.asList(defs.get(i)[3].split("/")).contains(key))return i+1;
        throw new IllegalArgumentException("상세 컬럼 미정의: "+sheet+" / "+key);
    }

    /** 원래 출력 범위를 유지하며 관련 없는 API를 다른 분석 대상에 임의로 연결하지 않는다. */
    static boolean relevant(Row r,String sheet){return r.sheet.equals(sheet)||sheet.equals("API 상세")&&!r.get("STATUS_ERRORS").isEmpty()||sheet.equals("보안 진단")&&(!r.get("ISSUES").isEmpty()||!r.get("RULE_RESULTS").isEmpty())||sheet.equals("DB·SQL")&&!r.get("SQL").isEmpty()||sheet.equals("데이터·호출 흐름")&&(!r.get("CALL_PATH").isEmpty()||!r.get("DATA_FLOW").isEmpty()||!r.get("EXTERNAL").isEmpty()||!r.get("OTHER_SINKS").isEmpty())||sheet.equals("분석 진단")&&!r.get("DIAGNOSTICS").isEmpty();}

    /** 개별 기여값을 한 번만 소비하고 남은 값은 별도 행에 원형으로 보존한다. */
    static List<Detail> project(Row row,String sheet,List<String[]> defs){
        if(!relevant(row,sheet))return Collections.emptyList();
        Map<String,List<String>> remaining=new LinkedHashMap<>();
        for(String[] def:defs)for(String key:def[3].split("/"))if(!IDENTITY.contains(key))remaining.putIfAbsent(key,new ArrayList<>(row.items(key)));
        List<Detail> out=new ArrayList<>();
        if(sheet.equals("API 상세")){
            // 명세, 샘플 및 선언 필드를 분리하여 실제 요청/응답 필드를 행 단위로 조회한다.
            Detail meta=new Detail(row,sheet,StableId.of("ITEM",row.get("ENTRY_ID"),sheet,"metadata"),"API 기본·호출 정보",defs.size());
            for(String key:Arrays.asList("CATEGORY","PURPOSE","ENTRY_SOURCE","STATUS_ERRORS","CALL_URL","CALL_HEADERS","CALL_BODY","RESPONSE_SAMPLE","CURL","POSTMAN_ID","CALL_READY"))takeAll(meta,remaining,key,sheet,defs);
            if(!meta.source.isEmpty())out.add(meta);
            Set<String> fields=new HashSet<>();
            for(FieldFact fact:row.fieldFacts){
                String key=fact.direction.equals("RES")?"RESPONSE":fact.location.equals("body")?"REQ_BODY":"REQ_PARAMS";
                if(!fields.add(fact.id))continue;
                Detail detail=new Detail(row,sheet,fact.id,"필드 선언",defs.size());
                takePrefix(detail,remaining,key,"["+fact.id+"] ",sheet,defs);
                takePrefix(detail,remaining,"VALIDATION","["+fact.id+"] ",sheet,defs);
                takePrefix(detail,remaining,"CLASS_REASON","["+fact.id+"] ",sheet,defs);
                if(detail.source.isEmpty())continue;
                detail.display(12,fact.direction.equals("REQ")?"요청":"응답");detail.display(13,fact.location);detail.display(15,fact.type+fact.description);detail.display(16,fact.required);detail.display(19,"보호 상태 미확인");detail.display(31,fact.evidence);detail.display(32,"선언 근거 / 실제 직렬화·검증 미확인");
                out.add(detail);
            }
        }else if(sheet.equals("보안 진단")){
            // 동일 Finding ID의 원인·개선·대안·검증을 한 행에 정렬한다. 다른 이슈의 가이드를 섞지 않는다.
            Set<String> ids=SecurityRules.findings(row).keySet();
            for(String id:ids){Detail detail=new Detail(row,sheet,id,"보안 이슈",defs.size());for(String key:ISSUE_KEYS)takePrefix(detail,remaining,key,id,sheet,defs);
                Row issue=row.issueRecords.get(id);if(issue==null&&row.get("ENTRY_ID").equals(id))issue=row;
                if(issue!=null){String loc=issue.get("EVIDENCE");if(!loc.isEmpty())detail.display(24,loc);detail.display(25,issue.get("CONFIDENCE"));}
                out.add(detail);
            }
        }
        // 각 원소는 구조화된 사실 또는 명시적인 원래 분석 키로 나타낸다. 원문 안의 LF를 분리하지 않는다.
        for(Map.Entry<String,List<String>> e:remaining.entrySet()){int sequence=0;for(String value:e.getValue()){
            Detail detail=new Detail(row,sheet,StableId.of("ITEM",row.get("ENTRY_ID"),sheet,e.getKey(),Integer.toString(++sequence),value),e.getKey(),defs.size());
            detail.add(e.getKey(),value);detail.display(column(sheet,e.getKey(),defs),value);out.add(detail);
        }}
        if(out.isEmpty())out.add(new Detail(row,sheet,StableId.of("ITEM",row.get("ENTRY_ID"),sheet,"identity"),"식별 정보",defs.size()));
        verify(row,sheet,defs,out);return out;
    }
    /** 접두어가 정확히 일치하는 구조화 원소만 소비한다. */
    private static void takePrefix(Detail d,Map<String,List<String>> remaining,String key,String prefix,String sheet,List<String[]> defs){List<String> list=remaining.get(key);if(list==null)return;Iterator<String> i=list.iterator();while(i.hasNext()){String v=i.next();if(v.startsWith(prefix)){d.add(key,v);d.display(column(sheet,key,defs),v);i.remove();}}}
    private static void takeAll(Detail d,Map<String,List<String>> remaining,String key,String sheet,List<String[]> defs){List<String> list=remaining.get(key);if(list==null)return;for(String v:list){d.add(key,v);d.display(column(sheet,key,defs),v);}list.clear();}
    /** 항목별 원본 다중집합과 상세 값 다중집합의 동등성을 검사한다(중복값도 보존). */
    private static void verify(Row row,String sheet,List<String[]> defs,List<Detail> details){Set<String> keys=new LinkedHashSet<>();for(String[] d:defs)for(String key:d[3].split("/"))if(!IDENTITY.contains(key))keys.add(key);for(String key:keys){Map<String,Integer> expected=new HashMap<>(),actual=new HashMap<>();for(String v:row.items(key))expected.merge(v,1,Integer::sum);for(Detail d:details)for(String v:d.source.getOrDefault(key,Collections.emptyList()))actual.merge(v,1,Integer::sum);if(!expected.equals(actual))throw new IllegalStateException("상세 투영 누락/중복: "+sheet+" / "+key);}}
}

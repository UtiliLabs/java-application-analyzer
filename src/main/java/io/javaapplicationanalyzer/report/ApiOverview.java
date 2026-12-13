package io.javaapplicationanalyzer.report;

import io.javaapplicationanalyzer.analysis.JavaSourceAnalyzer.FieldFact;
import io.javaapplicationanalyzer.analysis.JavaSourceAnalyzer.Row;
import io.javaapplicationanalyzer.analysis.SecurityRules;
import io.javaapplicationanalyzer.analysis.SecurityRules.PolicyDecision;
import io.javaapplicationanalyzer.model.*;
import java.util.*;

/** API 목록에 필요한 관측값만 고정 순서로 투영한다. 분석 사실 자체는 변경하지 않는다. */
final class ApiOverview {
    static final String FILE="01-API-Analysis.xlsx";
    private static final String UNKNOWN="판단 불가", NA="해당 없음";
    private static final int MAX_CELL=32767, MAX_BREAKS=253;
    private static final String[] LABELS={"API ID","API 한글명","HTTP Method","API URI","요청 데이터","응답 데이터",
            "개인신용정보 포함 여부","개인신용정보 항목명","DB 테이블명","DB 컬럼명","인증방식","API 권한",
            "API 호출 예시 (cURL)","소스 위치","API 설명","비고1","비고2","비고3"};
    private static final String[] EN={"API ID","API Name","HTTP Method","API URI","Request Data","Response Data",
            "Personal Credit Information","Personal Credit Fields","DB Tables","DB Columns","Authentication","API Permission",
            "API Call Example (cURL)","Source Location","API Description","Note 1","Note 2","Note 3"};
    private static final String[] KEYS={"displayId","name","method","uri","request","response","credit","creditFields",
            "tables","columns","authentication","permission","curl","source","description","note1","note2","note3"};
    private static final int[] WIDTHS={12,34,18,39,43,43,16,40,23,45,23,25,56,39,45,32,32,32};
    final Map<String,Entry> rows=new LinkedHashMap<>();
    final boolean overflow;
    private final ReportLanguage language;

    static final class Entry {
        final List<Object> cells;
        final Map<String,Object> json;
        final boolean overflow;
        Entry(String displayId,List<String> values,ReportLanguage language){
            cells=new ArrayList<>(values.size());
            json=new LinkedHashMap<>();
            boolean shortened=false;
            for(int i=0;i<values.size();i++){
                String value=values.get(i);
                json.put(KEYS[i],value);
                String safe=excelText(value);
                String shown=shorten(safe,displayId,KEYS[i],language);
                shortened|=!shown.equals(safe);
                cells.add(shown);
            }
            overflow=shortened;
        }
    }

    /** 안정 ID는 선택에만 사용하고 정해진 순서로 별도의 표시 번호를 부여한다. */
    ApiOverview(Collection<Row> apis,ReportLanguage language){
        this.language=language;
        List<Row> ordered=new ArrayList<>(apis);
        ordered.sort(Comparator.comparing((Row r)->r.sourceModule).thenComparing(r->r.sourceScope.name())
                .thenComparing(r->r.get("PATH")).thenComparing(r->r.get("METHOD"))
                .thenComparing(r->r.apiBoundary==null?"":r.apiBoundary.location).thenComparing(r->r.get("API_ID")));
        boolean shortened=false;
        int number=0;
        for(Row row:ordered){
            RunCancellation.check();
            String id=String.format(Locale.ROOT,"API-%03d",++number);
            Entry entry=new Entry(id,project(row,id),language);
            rows.put(row.get("API_ID"),entry);
            shortened|=entry.overflow;
        }
        overflow=shortened;
    }

    XlsxWriter.Sheet sheet(){
        List<XlsxWriter.Column> columns=new ArrayList<>();
        for(int i=0;i<LABELS.length;i++)columns.add(new XlsxWriter.Column(language.english()?EN[i]:LABELS[i],WIDTHS[i],0));
        String name=language.english()?"API Overview":"API 통합 분석";
        List<List<Object>> values=new ArrayList<>(rows.size());
        for(Entry entry:rows.values())values.add(entry.cells);
        return new XlsxWriter.Sheet(name,name,"",columns,values,2,language);
    }

    private List<String> project(Row row,String id){
        ApiBoundary boundary=row.apiBoundary;
        Set<String> request=new LinkedHashSet<>(),response=new LinkedHashSet<>();
        Set<String> requestCredit=new LinkedHashSet<>(),responseCredit=new LinkedHashSet<>();
        boolean reqUncertain=boundary==null||!boundary.requestResolved;
        boolean resUncertain=boundary==null||!boundary.responseResolved;
        boolean creditUncertain=boundary!=null&&(boundary.requestBody==ApiBoundary.Body.FILE||boundary.responseBody==ApiBoundary.Body.FILE
                ||boundary.responseBody==ApiBoundary.Body.SCALAR&&!boundary.scalarCreditResolved);
        Set<String> parents=new HashSet<>();
        for(FieldFact field:row.fieldFacts){
            int dot=field.path.lastIndexOf('.');
            if(dot>0){String parent=field.path.substring(0,dot);parents.add(field.direction+"/"+field.location+"/"+parent);
                if(parent.endsWith("[]"))parents.add(field.direction+"/"+field.location+"/"+parent.substring(0,parent.length()-2));}
        }
        for(FieldFact field:row.fieldFacts){
            boolean req=field.direction.equals("REQ");
            if(!req&&!field.direction.equals("RES"))continue;
            // 선언용 샘플이 있어도 전송 본문이 없는 종료에서는 응답 키·신용정보를 합산하지 않는다.
            if(!req&&boundary!=null&&boundary.responseBody==ApiBoundary.Body.NONE)continue;
            String key=wireKey(field,req);
            if(key.isEmpty()){
                if(field.location.equals("unknown"))reqUncertain=true;
                continue;
            }
            (req?request:response).add(key);
            if(req&&field.location.equals("parameter"))reqUncertain=true;
            if(field.sourceShape!=null&&field.sourceShape.format.equals("binary"))creditUncertain=true;
            switch(field.creditMeaning){
                case PRESENT:(req?requestCredit:responseCredit).add(key);break;
                case UNRESOLVED:
                    if(!field.privacy.isEmpty()||!parents.contains(field.specKey()))creditUncertain=true;
                    break;
                case EXCLUDED:break;
            }
        }
        if(boundary!=null){
            request.addAll(boundary.authenticationInputs);
            if(boundary.requestBody==ApiBoundary.Body.ARRAY&&request.stream().noneMatch(key->key.startsWith("body.")))request.add("body.[]");
            if(boundary.requestBody==ApiBoundary.Body.OBJECT&&request.stream().noneMatch(key->key.startsWith("body.")))request.add("body.{}");
            if(boundary.requestBody==ApiBoundary.Body.FILE)request.add("body.$");
            if(boundary.requestBody==ApiBoundary.Body.DYNAMIC)request.add(label("동적 본문 키","Dynamic body keys"));
            switch(boundary.responseBody){
                case SCALAR:
                    response.add("$");
                    break;
                case ARRAY:
                    if(response.isEmpty()){response.add("[]");creditUncertain=true;}
                    break;
                case FILE:response.add(label("파일 본문","File body"));break;
                case DYNAMIC:response.add(label("동적 키","Dynamic keys"));break;
                case VIEW:response.add(label("뷰 렌더링","View rendering"));break;
                case OBJECT:if(response.isEmpty())response.add("{}");break;
                case NONE:case UNKNOWN:break;
            }
        }
        boolean positive=!requestCredit.isEmpty()||!responseCredit.isEmpty();
        String credit=positive?"Y":reqUncertain||resUncertain||creditUncertain?label(UNKNOWN,"Undetermined"):"N";
        List<String> directions=new ArrayList<>();
        if(!requestCredit.isEmpty())directions.add(label("요청: ","Request: ")+String.join(", ",requestCredit));
        if(!responseCredit.isEmpty())directions.add(label("응답: ","Response: ")+String.join(", ",responseCredit));
        String[] db=database(row);
        String method=row.get("METHOD");
        if(method.equals("ANY"))method=label("미지정 (ANY)","Unspecified (ANY)");
        else if(method.isEmpty()||method.equals("UNRESOLVED"))method=label(UNKNOWN,"Undetermined");
        String authentication=boundary==null?"":boundary.authentication;
        String permission=boundary==null?"":boundary.permission;
        boolean contradiction=boundary!=null&&boundary.specComparison==SpecSecurity.Comparison.CONFLICT;
        String curl=row.get("CURL");
        if(curl.isEmpty()||contradiction||boundary!=null&&boundary.manualCall)
            curl=boundary!=null&&boundary.permission.equals("접근 차단")?label("생성 보류 (접근 차단)","Withheld (access denied)")
                    :label("생성 보류 (호출 주소·입력·인증 조건 확인 필요)","Withheld (verify address, inputs and authentication)");
        String name=row.get("NAME_KO");
        if(name.isEmpty()||name.equals("미확인"))name=boundary==null?"":boundary.name;
        String description=row.get("PURPOSE");
        if(description.equals("미확인")||description.isEmpty())
            description=databasePurpose(row);
        List<String> notes=notes(row,contradiction);
        return Arrays.asList(id,known(name),method,known(row.get("PATH")),data(request,reqUncertain),data(response,resUncertain),
                credit,positive?String.join("\n",directions):credit.equals("N")?label(NA,"Not applicable"):label(UNKNOWN,"Undetermined"),
                db[0],db[1],known(accessLabel(authentication)),known(accessLabel(permission)),curl,
                known(boundary==null?"":boundary.location),known(description),notes.get(0),notes.get(1),notes.get(2));
    }

    private static String wireKey(FieldFact field,boolean request){
        if(field.location.equals("unknown"))return "";
        if(field.path.isEmpty()){
            if(!request||!field.location.equals("body")||field.sourceShape==null
                    ||!Arrays.asList("string","integer","number","boolean","file","array").contains(field.sourceShape.kind))return "";
            return field.sourceShape.kind.equals("array")?"body.[]":"body.$";
        }
        return request&&!field.location.equals("parameter")?field.location+"."+field.path:field.path;
    }

    private String databasePurpose(Row row){
        Set<SqlFact.Operation> operations=new LinkedHashSet<>();
        for(Row related:row.relatedSql.values())for(SqlFact fact:related.sqlFacts)
            if(!fact.tables.isEmpty())operations.add(fact.operation);
        List<String> descriptions=new ArrayList<>();
        for(SqlFact.Operation operation:operations){
            switch(operation){
                case SELECT:descriptions.add(label("조회","reads"));break;
                case INSERT:descriptions.add(label("등록","inserts"));break;
                case UPDATE:descriptions.add(label("변경","updates"));break;
                case DELETE:descriptions.add(label("삭제","deletes"));break;
                case MERGE:descriptions.add(label("병합","merges"));break;
                default:break;
            }
        }
        return descriptions.isEmpty()?"":language.english()
                ?"Linked SQL "+String.join(", ",descriptions)+" records."
                :"연결된 SQL에서 "+String.join(", ",descriptions)+" 작업이 확인됩니다.";
    }

    /** SQL 모델의 테이블 소속과 연결된 SQL만 사용한다. */
    private String[] database(Row row){
        Map<String,Set<String>> tables=new TreeMap<>();
        boolean unresolved=false;
        for(Row related:row.relatedSql.values()){
            if(related.sqlFacts.isEmpty())unresolved=true;
            for(SqlFact fact:related.sqlFacts){
                unresolved|=fact.confidence!=Confidence.CONFIRMED;
                Map<String,Set<String>> factColumns=new TreeMap<>();
                for(SqlFact.TableUse table:fact.tables)factColumns.computeIfAbsent(table.table,k->new TreeSet<>());
                if(!fact.ddlStarColumns.isEmpty()&&factColumns.containsKey(fact.simpleStarTable))
                    factColumns.get(fact.simpleStarTable).addAll(fact.ddlStarColumns);
                for(SqlFact.ColumnUse use:fact.columns){
                    String owner="";
                    for(String table:factColumns.keySet())if(use.column.startsWith(table+".")&&table.length()>owner.length())owner=table;
                    if(owner.isEmpty())unresolved=true;
                    else factColumns.get(owner).add(use.column.substring(owner.length()+1));
                }
                factColumns.forEach((table,columns)->{
                    if(fact.dataSources.isEmpty())tables.computeIfAbsent(table,k->new TreeSet<>()).addAll(columns);
                    else for(SqlFact.DataSource source:fact.dataSources)
                        tables.computeIfAbsent(table+" ("+source.name+" / "+source.evidence+")",k->new TreeSet<>()).addAll(columns);
                });
            }
        }
        if(tables.isEmpty()){
            String state=!unresolved&&!row.get("DB_USED").equals("Y")&&row.apiBoundary!=null&&row.apiBoundary.noDirectDb
                    ?label(NA,"Not applicable"):label(UNKNOWN,"Undetermined");
            return new String[]{state,state};
        }
        List<String> names=new ArrayList<>(tables.keySet()),columns=new ArrayList<>();
        tables.forEach((table,values)->columns.add(table+": "+(values.isEmpty()?label(UNKNOWN,"Undetermined"):String.join(", ",values))));
        if(unresolved){names.add(label("일부 판단 불가","Partly undetermined"));columns.add(label("일부 판단 불가","Partly undetermined"));}
        return new String[]{String.join("\n",names),String.join("\n",columns)};
    }

    private List<String> notes(Row row,boolean contradiction){
        List<String> output=new ArrayList<>(3);
        Set<String> rules=new HashSet<>();
        if(contradiction)output.add(label("명세와 소스 인증 조건 대조 필요","Reconcile specification and source authentication"));
        List<PolicyDecision> decisions=new ArrayList<>(row.policyDecisions);
        decisions.sort(Comparator.comparingInt((PolicyDecision p)->severity(p.severity)).thenComparing(p->!p.confirmed).thenComparing(p->p.findingId));
        for(PolicyDecision decision:decisions){
            if(output.size()>=3)break;
            Row issue=row.issueRecords.get(decision.findingId);
            if(!decision.active||issue==null||issue.finding==null||!rules.add(issue.finding.rule))continue;
            String rule=issue.finding.rule;
            if(rule.equals("API_CSRF_DISABLED")&&(row.apiBoundary==null||!row.apiBoundary.csrfReview))continue;
            String caption=SecurityRules.businessCaption(rule,language.english());
            output.add(caption+(decision.confirmed?label(" 확인됨"," confirmed"):label(" 확인 필요"," requires review")));
        }
        while(output.size()<3)output.add("");
        return output;
    }
    private static int severity(String severity){
        switch(severity){case "CRITICAL":return 0;case "HIGH":return 1;case "MEDIUM":return 2;case "LOW":return 3;default:return 4;}
    }
    private String known(String value){return value.trim().isEmpty()?label(UNKNOWN,"Undetermined"):value;}
    private String data(Set<String> values,boolean unresolved){
        if(values.isEmpty())return unresolved?label(UNKNOWN,"Undetermined"):label(NA,"Not applicable");
        return String.join(", ",values)+(unresolved?label("\n일부 판단 불가","\nPartly undetermined"):"");
    }
    private String label(String ko,String en){return language.english()?en:ko;}
    private String accessLabel(String value){
        if(!language.english())return value;
        List<String> parts=new ArrayList<>();
        for(String part:value.split(" / "))parts.add(language.text(part));
        return String.join(" / ",parts);
    }
    private static String excelText(String full){
        String normalized=full.replace("\r\n","\n").replace('\r','\n');
        StringBuilder safe=new StringBuilder(normalized.length());
        normalized.codePoints().forEach(point->{
            boolean valid=point==9||point==10||point>=32&&point<=0xD7FF||point>=0xE000&&point<=0xFFFD||point>=0x10000;
            safe.appendCodePoint(valid?point:0xFFFD);
        });
        return safe.toString();
    }

    /** 저장 한계를 넘는 값만 항목 경계에서 요약하고 JSON의 같은 필드를 가리킨다. */
    static String shorten(String full,String id,String key,ReportLanguage language){
        long breaks=full.chars().filter(c->c=='\n').count();
        if(full.length()<=MAX_CELL&&breaks<=MAX_BREAKS)return full;
        String reference=(language.english()?"[…] Full text: ":"[…] 전체값: ")+"analysis-result.json / "+id+" / "+key;
        int limit=Math.min(full.length(),MAX_CELL-reference.length()-1),newlines=0,lastBoundary=0;
        for(int i=0;i<limit;i++){
            char ch=full.charAt(i);
            if(ch=='\n'&&++newlines>=MAX_BREAKS)break;
            if(ch=='\n'||ch==','&&i+1<full.length()&&full.charAt(i+1)==' '||ch==' '&&key.equals("description"))
                lastBoundary=i;
        }
        // 잘린 명령처럼 실행 가능한 접두사나 불완전한 속성명은 표시하지 않는다.
        return lastBoundary==0||key.equals("curl")?reference:full.substring(0,lastBoundary)+"\n"+reference;
    }
}

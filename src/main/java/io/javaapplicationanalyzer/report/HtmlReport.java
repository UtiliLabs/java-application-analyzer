package io.javaapplicationanalyzer.report;

import io.javaapplicationanalyzer.analysis.JavaSourceAnalyzer.Row;
import io.javaapplicationanalyzer.model.RunCancellation;
import io.javaapplicationanalyzer.model.SourceFile;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.*;

/** 오프라인 목록과 선택 레코드의 전체 근거를 한 파일로 출력한다. */
final class HtmlReport {
    private static final List<String> SUMMARY=Arrays.asList("NAME_KO","METHOD","PATH","MODULE","CATEGORY","MAX_SEVERITY","CONFIDENCE");
    private static final List<String> FILTERS=SUMMARY.subList(1,SUMMARY.size());
    private static final List<String> REVIEW=Arrays.asList("PRIORITY","MAX_SEVERITY","FINDING_COUNT","SUSPECT_COUNT","CONFIDENCE","REQ_PI","RES_PI","AUTHZ");

    private HtmlReport(){}

    static void write(Path file,List<Row> rows,List<String[]> schema,String notice,ReportLanguage lang,
                      Map<String,List<String[]>> detailSchema)throws IOException{
        boolean all=detailSchema.keySet().containsAll(Arrays.asList("API 상세","DB·SQL","데이터·호출 흐름","보안 진단"));
        Set<String> visible=new LinkedHashSet<>();
        if(!all){
            for(List<String[]> columns:detailSchema.values())for(String[] column:columns)
                Collections.addAll(visible,column[3].split("/"));
            if(detailSchema.containsKey("API 상세"))Collections.addAll(visible,"ENTRY_SOURCE","PURPOSE","CATEGORY");
            if(detailSchema.containsKey("보안 진단"))visible.addAll(REVIEW);
            List<Row> selected=new ArrayList<>();
            for(Row row:rows)if(detailSchema.keySet().stream().anyMatch(sheet->DetailProjection.relevant(row,sheet)))selected.add(row);
            rows=selected;
        }
        Map<String,String> labels=new HashMap<>();
        for(String[] column:schema)labels.put(column[2],lang.text(column[3]));
        try(BufferedWriter w=PrivateOutput.writer(file)){
            w.write("<!doctype html><html lang=\""+lang.code()+"\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; base-uri 'none'; form-action 'none'\"><title>"+lang.text("JAA 분석 보고서")+"</title><style>");
            copyResource(w,"report-html.css");
            w.write("</style></head><body><main><header><h1>"+lang.text("JAA API 통합 분석")+"</h1><p>"+escape(notice)+"</p></header>");
            w.write("<div class=\"controls\"><label>"+lang.text("검색")+"<input id=\"query\" type=\"search\" placeholder=\""+lang.text("API, 필드, 보안 이슈 검색")+"\"></label>");
            for(String key:FILTERS){
                w.write("<label>"+escape(labels.get(key))+"<select data-key=\""+key+"\"><option value=\"\">"+localized(lang,"전체","All")+"</option>");
                Set<String> values=new TreeSet<>();
                for(Row row:rows)values.add(value(row,key,lang));
                for(String value:values)w.write("<option>"+escape(value)+"</option>");
                w.write("</select></label>");
            }
            w.write("</div><div class=\"summary\"><span>"+localized(lang,"소스 API ","Source APIs ")+rows.stream().filter(row->row.get("ROW_TYPE").equals("API")).count()+"</span><span>"+localized(lang,"표시 결과 ","Showing ")+"<span id=\"count\" aria-live=\"polite\"></span>"+localized(lang,"행"," records")+"</span></div>");
            w.write("<section class=\"results\" aria-label=\""+localized(lang,"분석 목록","Analysis records")+"\"><table><thead><tr>");
            for(String key:SUMMARY)w.write("<th scope=\"col\"><button type=\"button\" data-sort=\""+key+"\">"+escape(labels.get(key))+"</button></th>");
            w.write("</tr></thead><tbody>");
            for(int index=0;index<rows.size();index++){
                RunCancellation.check();
                Row row=rows.get(index);
                w.write("<tr data-record=\""+index+"\">");
                for(String key:SUMMARY){
                    String value=escape(value(row,key,lang));
                    w.write("<td data-key=\""+key+"\" data-label=\""+escape(labels.get(key))+"\">");
                    if(key.equals("NAME_KO"))w.write("<button class=\"entry\" type=\"button\" aria-controls=\"detail\" aria-expanded=\"false\">"+value+"</button><small>"+escape(row.get("ROW_TYPE")+(row.sourceScope==SourceFile.Scope.TEST?localized(lang," / 테스트 소스"," / Test source"):""))+"</small>");
                    else if(key.equals("MAX_SEVERITY")||key.equals("CONFIDENCE"))w.write("<span class=\"flag\" data-state=\""+value+"\">"+value+"</span>");
                    else w.write(value);
                    w.write("</td>");
                }
                w.write("</tr>");
            }
            w.write("</tbody></table></section><section id=\"detail\" hidden aria-label=\""+localized(lang,"선택한 분석 상세","Selected record details")+"\"><button id=\"close-detail\" type=\"button\">"+localized(lang,"닫기","Close")+"</button><div id=\"detail-content\"></div></section></main>");
            for(int index=0;index<rows.size();index++){
                RunCancellation.check();
                writeDetail(w,rows.get(index),index,schema,labels,lang,all?null:visible);
            }
            w.write("<script>");copyResource(w,"report-html.js");w.write("</script></body></html>");
        }
    }

    private static void writeDetail(Writer w,Row row,int index,List<String[]> schema,Map<String,String> labels,ReportLanguage lang,Set<String> visible)throws IOException{
        w.write("<template id=\"record-"+index+"\"><h2 tabindex=\"-1\">"+escape(value(row,"NAME_KO",lang))+"</h2>");
        w.write("<section class=\"group review\"><h3>"+localized(lang,"주요 점검 결과","Review summary")+"</h3><dl>");
        for(String key:REVIEW)if(visible==null||visible.contains(key))writeValue(w,key,row,labels,lang);
        w.write("</dl></section><details class=\"evidence\"><summary>"+localized(lang,"전체 분석 근거","Full analysis evidence")+"</summary>");
        String group=null;
        for(String[] column:schema){
            String key=column[2];
            if(key.equals("PART")||REVIEW.contains(key)||visible!=null&&!visible.contains(key))continue;
            if(!column[1].equals(group)){
                if(group!=null)w.write("</dl></section>");
                group=column[1];
                w.write("<section class=\"group\"><h3>"+escape(lang.text(group))+"</h3><dl>");
            }
            writeValue(w,key,row,labels,lang);
        }
        if(group!=null)w.write("</dl></section>");
        w.write("</details></template>");
    }

    private static void writeValue(Writer w,String key,Row row,Map<String,String> labels,ReportLanguage lang)throws IOException{
        String text=lang.row(row,key);
        w.write("<dt>"+escape(labels.get(key))+"</dt><dd>"+escape(text.isEmpty()?"—":text)+"</dd>");
    }

    private static String value(Row row,String key,ReportLanguage lang){
        String value=lang.row(row,key);
        if(key.equals("NAME_KO"))return ReportLabels.title(row,lang);
        if(key.equals("MODULE"))return ReportLabels.module(row,lang);
        if(value.isEmpty())return "—";
        if(key.equals("CONFIDENCE")){
            String state=row.get(key).split("[^A-Z_]",2)[0];
            if(!state.isEmpty())return state;
        }
        return value;
    }

    private static void copyResource(Writer w,String file)throws IOException{
        try(InputStream in=HtmlReport.class.getResourceAsStream("/jaa/"+file)){
            if(in==null)throw new IOException("HTML report asset missing");
            Reader reader=new InputStreamReader(in,StandardCharsets.UTF_8);
            char[] buffer=new char[4096];
            int length;
            while((length=reader.read(buffer))!=-1)w.write(buffer,0,length);
        }
    }

    private static String localized(ReportLanguage lang,String ko,String en){return lang.english()?en:ko;}
    private static String escape(String s){return s.replace("&","&amp;").replace("<","&lt;").replace(">","&gt;").replace("\"","&quot;").replace("'","&#39;");}
}

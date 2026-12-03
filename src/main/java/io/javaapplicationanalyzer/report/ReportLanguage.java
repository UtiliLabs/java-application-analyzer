package io.javaapplicationanalyzer.report;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;

/** Localizes generated display labels, never analysis keys, identifiers or source evidence. */
public final class ReportLanguage {
    private final boolean english;
    private ReportLanguage(boolean english){this.english=english;}
    public static ReportLanguage of(String code){if(!"ko".equals(code)&&!"en".equals(code))throw new IllegalArgumentException("report.language");return new ReportLanguage("en".equals(code));}
    public boolean english(){return english;}
    public String code(){return english?"en":"ko";}
    private static final class Catalog {
        static final Map<String,String> TEXT=load();
        private static Map<String,String> load(){Map<String,String> m=new LinkedHashMap<>();try(InputStream in=ReportLanguage.class.getResourceAsStream("/jaa/report-en.tsv")){if(in==null)throw new IOException("missing report catalog");try(BufferedReader r=new BufferedReader(new InputStreamReader(in,StandardCharsets.UTF_8))){r.readLine();String line;while((line=r.readLine())!=null){String[] p=line.split("\t",-1);if(p.length!=2||m.put(p[0],p[1])!=null)throw new IOException("invalid report catalog");}}}catch(IOException e){throw new IllegalStateException(e);}return Collections.unmodifiableMap(m);}
    }
    public String text(String value){if(!english||value.isEmpty())return value;String exact=Catalog.TEXT.get(value);if(exact!=null)return exact;
        if(value.matches("SEC-[0-9a-f]{64}: (?s:.*)")){int split=value.indexOf(": ")+2;return value.substring(0,split)+text(value.substring(split));}
        if(value.matches("[A-Z_]+ / NOT_ANALYZED / .*")){int split=value.lastIndexOf(" / ")+3;return value.substring(0,split)+text(value.substring(split));}
        if(value.matches("SEC-[0-9a-f]{64} / [A-Z_]+ / (확인|의심) / [A-Z]+"))return value.replace(" / 확인 / "," / Confirmed / ").replace(" / 의심 / "," / Suspected / ");
        if(value.startsWith("JAA | "))return "JAA | "+text(value.substring(6));
        int boundary=value.indexOf(" / ");
        if(boundary>0){
            String prefix=Catalog.TEXT.get(value.substring(0,boundary));
            if(prefix!=null){
                String suffix=value.substring(boundary+3);
                return prefix+" / "+Catalog.TEXT.getOrDefault(suffix,suffix);
            }
        }
        int colon=value.indexOf(": ");
        if(colon>0){
            String prefix=Catalog.TEXT.get(value.substring(0,colon));
            if(prefix!=null){
                String suffix=value.substring(colon+2);
                return prefix+": "+Catalog.TEXT.getOrDefault(suffix,suffix);
            }
        }
        return value;
    }
    public String notice(String value){return text(value)+(english?"\nEnglish display coverage is incomplete; original technical and untranslated diagnostic text is retained.":"");}
    private static final Set<String> DISPLAY=Collections.unmodifiableSet(new HashSet<>(Arrays.asList("ROW_TYPE","CONFIDENCE","DIAGNOSTICS","COVERAGE","RULE_RESULTS","ISSUES","REASONS","IMPACTS","FIXES","ALTERNATIVES","SAFE_EXAMPLES","CHECKS","POLICY","CALL_READY","REVIEW_STATUS","PRIORITY","SEVERITY_COUNTS","TRANSPORT")));
    public String cell(String key,String value){
        if(!english||!DISPLAY.contains(key))return value;
        if(key.equals("PRIORITY"))return text(value.replace("최대 ","Highest ").replace(" / 확인 "," / Confirmed ")
                .replace(" / 검토 후보 "," / Review candidates ").replace(" 평문 후보"," plaintext candidate")
                .replace("보호정보 목적지 확인","Protected-data destination observed")
                .replace("분석 한계 수동 확인","Review analysis limits manually")
                .replace("선언 및 실제 운영 조건 검토","Review declarations and runtime conditions"));
        if(key.equals("SEVERITY_COUNTS"))return value.replace("원본 ","Original ").replace(" 확인 "," confirmed ")
                .replace(" 의심 "," suspected ").replace("유효 위험도 ","Effective severity ");
        return text(value);
    }
    public String row(io.javaapplicationanalyzer.analysis.JavaSourceAnalyzer.Row r,String key){if(!english||!DISPLAY.contains(key))return r.get(key);if(key.equals("RULE_RESULTS")&&!r.ruleEvaluations.isEmpty()){List<String> projected=new ArrayList<>();for(io.javaapplicationanalyzer.model.RuleEvaluationFact f:r.ruleEvaluations)projected.add(io.javaapplicationanalyzer.analysis.SecurityRules.renderEvaluation(f,true));return String.join("\n",projected);}List<String> values=r.items(key);List<String> result=new ArrayList<>();for(String v:values)result.add(cell(key,v));return String.join("\n",result);}
    List<Object> details(DetailProjection.Detail detail){if(!english)return detail.cells;List<Object> out=new ArrayList<>(detail.cells);
        out.set(0,text(out.get(0).toString()));out.set(7,text(detail.kind)+" / "+detail.id);
        // Source-bearing cells are translated only by their declared display key. Names, SQL, payloads and evidence remain unchanged.
        for(Map.Entry<String,List<String>> item:detail.source.entrySet())if(DISPLAY.contains(item.getKey()))for(String value:item.getValue()){
            String translated=cell(item.getKey(),value);if(translated.equals(value))continue;
            for(int i=8;i<out.size();i++)if(out.get(i).equals(value))out.set(i,translated);
        }
        if(detail.kind.equals("필드 선언"))for(int i:new int[]{11,18,31})if(i<out.size())out.set(i,text(out.get(i).toString()));
        return out;
    }
}

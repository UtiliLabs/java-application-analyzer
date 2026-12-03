package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.config.Settings;
import io.javaapplicationanalyzer.model.FindingScope;
import java.util.*;

/** Exercise typed business events without constructing a parser or execution state. */
public final class SinkFlowAnalyzerTest {
    private static int checks;
    private static void check(boolean condition,String message){if(!condition)throw new AssertionError(message);checks++;}
    private static final Settings SETTINGS=Settings.defaults();
    private static final class Fixture {
        final SemanticEntry entry=new SemanticEntry("api","API","API 상세");
        final List<String> facts=new ArrayList<>();
        final SinkFlowAnalyzer.Site site=new SinkFlowAnalyzer.Site(entry,"T.java:7","T#m()","METHOD_INVOCATION",4,2,3,FindingScope.file("T.java"),"TRUE",true,(origin,destination,depth)->facts.add(origin.path+":"+destination+":"+depth));
        boolean rule(String id){return entry.issueRecords.values().stream().anyMatch(x->x.issueRule.equals(id));}
    }
    private static DataOrigin source(String name,DataOrigin.Protection state){return new DataOrigin(name,"java.lang.String",state,PrivacyClassifier.classify(name,name,"String","","",SETTINGS));}
    public static void main(String[] args){
        DataOrigin personal=source("phoneNo",DataOrigin.Protection.ORIGINAL),encrypted=source("phoneNo",DataOrigin.Protection.ENCRYPTED),url=source("url",DataOrigin.Protection.ORIGINAL);
        Fixture f=new Fixture();
        check(SinkFlowAnalyzer.direct(SETTINGS,()->f.site,"org.slf4j.Logger","info",Arrays.asList(null,personal),3,"","",""),"recognize log");
        check(f.rule("PRIVACY_LOG")&&"Y".equals(f.entry.get("LOG_PRIV")),"log evidence");
        check(f.facts.equals(Collections.singletonList("phoneNo:로그 인자:3")),"direct typed event");
        check(f.entry.get("OTHER_SINKS").contains("#2")&&f.entry.get("OTHER_SINKS").contains("조건 TRUE"),"argument and condition evidence");
        Fixture h=new Fixture();
        SinkFlowAnalyzer.direct(SETTINGS,()->h.site,"org.springframework.web.client.RestTemplate","postForObject",Arrays.asList(url,personal,null),1,"POST","HTTPS","https://example.invalid/send");
        check(h.rule("PRIVACY_TRANSFER")&&"Y".equals(h.entry.get("EXT_PRIV")),"body exposure");
        check(h.facts.contains("url:HTTP 목적지 인자 후보:1")&&h.facts.contains("phoneNo:HTTP 본문 인자 후보:1"),"destination vs body");
        Fixture e=new Fixture();
        SinkFlowAnalyzer.direct(SETTINGS,()->e.site,"org.springframework.web.client.RestTemplate","postForObject",Arrays.asList(url,encrypted,null),1,"POST","","");
        check(!e.rule("PRIVACY_TRANSFER")&&"Y".equals(e.entry.get("EXT_PRIV")),"protection distinguished from inclusion");
        Fixture u=new Fixture();
        SinkFlowAnalyzer.http(SETTINGS,u.site,"java.net.http.HttpClient","",new DataOrigin.HttpRequestFact("POST","HTTP","http://example.invalid/send",url,null,true),1,true);
        check(u.rule("HTTP_CLEAR")&&u.rule("SSRF_DESTINATION"),"fluent transport and destination");
        check(!u.rule("PRIVACY_TRANSFER")&&u.entry.get("DIAGNOSTICS").contains("미해결"),"unknown body is not proof");
        Fixture n=new Fixture();
        check(!SinkFlowAnalyzer.direct(SETTINGS,()->{throw new AssertionError("non-sink site evaluated");},"T","info",Arrays.asList(personal),1,"","",""),"no false recognition or metadata allocation");
        check(n.facts.isEmpty()&&n.entry.issueRecords.isEmpty(),"no sink facts");
        System.out.println("Sink event checks: "+checks+" passed");
    }
}

package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.JavaDeclarationIndex.Unit;
import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;
import java.util.*;

/** Static declarations, not runtime controls. Discovery is independent of argument values. */
final class DeclarationSecurity {
    enum Decision { RISK, CONTROL, UNRESOLVED }
    private DeclarationSecurity(){}
    static String target(String owner,String method,int arity){
        if(owner==null)return null;
        if(owner.equals("org.springframework.web.multipart.MultipartFile")&&method.equals("transferTo")&&arity==1)return "FILE_UPLOAD";
        if(arity!=2)return null;
        boolean feature=method.equals("setFeature")&&Arrays.asList("javax.xml.parsers.DocumentBuilderFactory","javax.xml.parsers.SAXParserFactory","org.xml.sax.XMLReader","javax.xml.transform.TransformerFactory","javax.xml.validation.SchemaFactory").contains(owner);
        boolean attribute=method.equals("setAttribute")&&Arrays.asList("javax.xml.parsers.DocumentBuilderFactory","javax.xml.transform.TransformerFactory").contains(owner);
        boolean property=method.equals("setProperty")&&Arrays.asList("javax.xml.validation.SchemaFactory","org.xml.sax.XMLReader","javax.xml.stream.XMLInputFactory").contains(owner);
        return feature||attribute||property?"XML_EXTERNAL":null;
    }
    static String possibleRule(String method){
        if(method.equals("transferTo"))return "FILE_UPLOAD";
        if(Arrays.asList("setAttribute","setProperty","setFeature").contains(method))return "XML_EXTERNAL";
        return null;
    }
    private static Decision booleanDecision(Object value,boolean riskValue){
        return !(value instanceof Boolean)?Decision.UNRESOLVED:((Boolean)value)==riskValue?Decision.RISK:Decision.CONTROL;
    }
    /** XML 표준 파서 및 변환기에서 명시적으로 외부 접근을 열어 둔 설정을 구별한다. */
    static Decision xml(Unit unit,String type,String method,List<? extends ExpressionTree> args,Set<String> shadowed,StaticStrings strings){
        if(type==null)return Decision.UNRESOLVED;
        String property=strings.get(args.get(0));
        // 표준 XMLConstants의 직접 멤버만 허용한다. 동명 변수나 사용자 타입은 제외한다.
        if(property==null&&args.get(0) instanceof MemberSelectTree){
            MemberSelectTree member=(MemberSelectTree)args.get(0);String owner=member.getExpression().toString();
            if(!shadowed.contains(owner)&&unit.resolve(owner).equals("javax.xml.XMLConstants")){
                switch(member.getIdentifier().toString()){
                    case "ACCESS_EXTERNAL_DTD":property="http://javax.xml.XMLConstants/property/accessExternalDTD";break;
                    case "ACCESS_EXTERNAL_SCHEMA":property="http://javax.xml.XMLConstants/property/accessExternalSchema";break;
                    case "ACCESS_EXTERNAL_STYLESHEET":property="http://javax.xml.XMLConstants/property/accessExternalStylesheet";break;
                    case "FEATURE_SECURE_PROCESSING":property="http://javax.xml.XMLConstants/feature/secure-processing";break;
                    default:break;
                }
            }
        }
        if(property==null)return Decision.UNRESOLVED;
        Object value=args.get(1) instanceof LiteralTree?((LiteralTree)args.get(1)).getValue():strings.get(args.get(1));
        boolean parser=Arrays.asList("javax.xml.parsers.DocumentBuilderFactory","javax.xml.parsers.SAXParserFactory","org.xml.sax.XMLReader").contains(type);
        boolean jaxp=Arrays.asList("javax.xml.parsers.DocumentBuilderFactory","javax.xml.parsers.SAXParserFactory","javax.xml.transform.TransformerFactory","javax.xml.validation.SchemaFactory").contains(type);
        if(method.equals("setFeature")){
            if(parser&&Arrays.asList("http://xml.org/sax/features/external-general-entities","http://xml.org/sax/features/external-parameter-entities","http://apache.org/xml/features/nonvalidating/load-external-dtd").contains(property))return booleanDecision(value,true);
            if(parser&&property.equals("http://apache.org/xml/features/disallow-doctype-decl"))return booleanDecision(value,false);
            if(jaxp&&property.equals("http://javax.xml.XMLConstants/feature/secure-processing"))return booleanDecision(value,false);
            return Decision.UNRESOLVED;
        }
        if(type.equals("javax.xml.stream.XMLInputFactory")&&method.equals("setProperty")&&Arrays.asList("javax.xml.stream.isSupportingExternalEntities","javax.xml.stream.supportDTD").contains(property))return booleanDecision(value,true);
        boolean attribute=Arrays.asList("javax.xml.parsers.DocumentBuilderFactory","javax.xml.transform.TransformerFactory").contains(type)&&method.equals("setAttribute");
        boolean propertySetter=Arrays.asList("javax.xml.validation.SchemaFactory","org.xml.sax.XMLReader","javax.xml.stream.XMLInputFactory").contains(type)&&method.equals("setProperty");
        if((attribute||propertySetter)&&value instanceof String&&Arrays.asList("http://javax.xml.XMLConstants/property/accessExternalDTD","http://javax.xml.XMLConstants/property/accessExternalSchema","http://javax.xml.XMLConstants/property/accessExternalStylesheet").contains(property))return ((String)value).trim().isEmpty()?Decision.CONTROL:Decision.RISK;
        return Decision.UNRESOLVED;
    }
}

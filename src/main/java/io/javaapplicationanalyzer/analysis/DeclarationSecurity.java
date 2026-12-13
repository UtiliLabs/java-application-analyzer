package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.JavaDeclarationIndex.Unit;
import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;
import java.util.*;
import java.util.function.Function;

/** Static declarations, not runtime controls. Discovery is independent of argument values. */
final class DeclarationSecurity {
    enum Decision { RISK, CONTROL, UNRESOLVED }
    enum IvUse { UNKNOWN, DECRYPT_ONLY, CBC_ENCRYPT, GCM_ENCRYPT, GCM_REUSE }
    private DeclarationSecurity(){}
    static String target(String owner,String method,int arity){
        if(owner==null)return null;
        if(xmlParse(owner,method,arity))return "XML_EXTERNAL";
        if(owner.equals("java.io.ObjectInputStream")&&arity==0&&(method.equals("readObject")||method.equals("readUnshared")))return "DESERIALIZATION";
        if(owner.equals("org.springframework.web.multipart.MultipartFile")&&method.equals("transferTo")&&arity==1)return "FILE_UPLOAD";
        if(arity!=2)return null;
        boolean feature=method.equals("setFeature")&&Arrays.asList("javax.xml.parsers.DocumentBuilderFactory","javax.xml.parsers.SAXParserFactory","org.xml.sax.XMLReader","javax.xml.transform.TransformerFactory","javax.xml.validation.SchemaFactory").contains(owner);
        boolean attribute=method.equals("setAttribute")&&Arrays.asList("javax.xml.parsers.DocumentBuilderFactory","javax.xml.transform.TransformerFactory").contains(owner);
        boolean property=method.equals("setProperty")&&Arrays.asList("javax.xml.validation.SchemaFactory","org.xml.sax.XMLReader","javax.xml.stream.XMLInputFactory").contains(owner);
        return feature||attribute||property?"XML_EXTERNAL":null;
    }
    static boolean xmlParse(String owner,String method,int arity){
        return method.equals("parse")&&arity>=1&&arity<=2&&"javax.xml.parsers.DocumentBuilder".equals(owner);
    }
    static String possibleRule(String method){
        if(method.equals("transferTo"))return "FILE_UPLOAD";
        if(Arrays.asList("setAttribute","setProperty","setFeature").contains(method))return "XML_EXTERNAL";
        return null;
    }
    /** 단순 지역 선언과 선형 init 호출에서만 암호 모드 및 같은 키 재사용 근거를 해석한다. */
    static IvUse ivUse(MethodTree method,NewClassTree spec,Function<String,String> resolve,StaticStrings strings){
        String cipherType="javax.crypto.Cipher",keyType="javax.crypto.spec.SecretKeySpec";
        Map<String,String> ciphers=new HashMap<>();
        Set<String> locals=new HashSet<>(),knownKeys=new HashSet<>(),gcmKeys=new HashSet<>();
        for(VariableTree parameter:method.getParameters())locals.add(parameter.getName());
        List<? extends StatementTree> statements=method.getBody().getStatements();
        if(statements.size()>128)return IvUse.UNKNOWN;
        String specName="";
        boolean decrypt=false,cbc=false,gcm=false,reuse=false;
        for(StatementTree statement:statements){
            if(statement instanceof VariableTree){
                VariableTree variable=(VariableTree)statement;
                ExpressionTree value=PathValueSemantics.unwrap(variable.getInitializer());
                String name=variable.getName();
                if(value==spec)specName=name;
                else if(value instanceof NewClassTree&&resolve.apply(((NewClassTree)value).getIdentifier().toString()).equals(keyType))knownKeys.add(name);
                else if(value instanceof MethodInvocationTree){
                    MethodInvocationTree call=(MethodInvocationTree)value;
                    if(call.getMethodSelect() instanceof MemberSelectTree&&call.getArguments().size()==1){
                        MemberSelectTree select=(MemberSelectTree)call.getMethodSelect();
                        String owner=select.getExpression().toString();
                        if(select.getIdentifier().equals("getInstance")&&!locals.contains(owner)&&resolve.apply(owner).equals(cipherType)){
                            String algorithm=strings.get(call.getArguments().get(0));
                            if(algorithm!=null)ciphers.put(name,algorithm.toUpperCase(Locale.ROOT));
                        }
                    }
                }
                locals.add(name);
                continue;
            }
            ExpressionTree expression=statement instanceof ExpressionStatementTree?((ExpressionStatementTree)statement).getExpression()
                    :statement instanceof ReturnTree?((ReturnTree)statement).getExpression():null;
            if(!(expression instanceof MethodInvocationTree))return IvUse.UNKNOWN;
            MethodInvocationTree call=(MethodInvocationTree)expression;
            if(!(call.getMethodSelect() instanceof MemberSelectTree))return IvUse.UNKNOWN;
            MemberSelectTree selector=(MemberSelectTree)call.getMethodSelect();
            String algorithm=ciphers.get(selector.getExpression().toString());
            if(algorithm==null)return IvUse.UNKNOWN;
            if(selector.getIdentifier().equals("doFinal")||selector.getIdentifier().equals("update"))continue;
            List<? extends ExpressionTree> args=call.getArguments();
            if(!selector.getIdentifier().equals("init")||args.size()!=3)return IvUse.UNKNOWN;
            ExpressionTree parameters=PathValueSemantics.unwrap(args.get(2));
            if(parameters!=spec&&!(parameters instanceof IdentifierTree&&((IdentifierTree)parameters).getName().equals(specName)))continue;
            ExpressionTree mode=PathValueSemantics.unwrap(args.get(0));
            if(!(mode instanceof MemberSelectTree))return IvUse.UNKNOWN;
            MemberSelectTree constant=(MemberSelectTree)mode;
            String qualifier=constant.getExpression().toString();
            if(locals.contains(qualifier)||!resolve.apply(qualifier).equals(cipherType))return IvUse.UNKNOWN;
            if(constant.getIdentifier().equals("DECRYPT_MODE")){decrypt=true;continue;}
            if(!constant.getIdentifier().equals("ENCRYPT_MODE"))return IvUse.UNKNOWN;
            if(algorithm.matches("[^/]+/CBC/[^/]+"))cbc=true;
            else if(algorithm.matches("[^/]+/GCM/[^/]+")){
                gcm=true;
                ExpressionTree key=PathValueSemantics.unwrap(args.get(1));
                if(key instanceof IdentifierTree&&knownKeys.contains(((IdentifierTree)key).getName()))
                    reuse|=!gcmKeys.add(((IdentifierTree)key).getName());
            }else return IvUse.UNKNOWN;
        }
        if(cbc&&gcm)return IvUse.UNKNOWN;
        if(cbc)return IvUse.CBC_ENCRYPT;
        if(gcm)return reuse?IvUse.GCM_REUSE:IvUse.GCM_ENCRYPT;
        return decrypt?IvUse.DECRYPT_ONLY:IvUse.UNKNOWN;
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

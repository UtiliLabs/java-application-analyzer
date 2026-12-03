package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.JavaDeclarationIndex.Unit;
import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;
import java.util.*;

/** Independent transport syntax adapter: accepts declared receiver types and syntax,
 * returns immutable HTTP request shapes without touching flow state or reports.
 * Shared by data flow, security evaluation and external dependency analysis. */
final class HttpRequestSyntax {
    private HttpRequestSyntax(){}
    private static String stringLiteral(ExpressionTree e){return e instanceof LiteralTree&&((LiteralTree)e).getValue() instanceof String?(String)((LiteralTree)e).getValue():null;}
    /** 표준 HTTP 요청의 직접 구문. 주소와 본문 표현식은 실행하지 않고 평가 순서만 보존한다. */
    static final class HttpChain {
        final String type,verb,response;final ExpressionTree address,body;
        final List<MethodInvocationTree> components;
        HttpChain(String type,String verb,ExpressionTree address,ExpressionTree body,String response,MethodInvocationTree... components){
            this.type=type;this.verb=verb;this.address=address;this.body=body;this.response=response;
            this.components=Collections.unmodifiableList(Arrays.asList(components.clone()));
        }
    }
    static String callName(MethodInvocationTree call){return call.getMethodSelect() instanceof MemberSelectTree?((MemberSelectTree)call.getMethodSelect()).getIdentifier().toString():"";}
    private static MethodInvocationTree previousCall(MethodInvocationTree call){if(!(call.getMethodSelect() instanceof MemberSelectTree))return null;ExpressionTree previous=((MemberSelectTree)call.getMethodSelect()).getExpression();return previous instanceof MethodInvocationTree?(MethodInvocationTree)previous:null;}
    /** import의 첫 타입을 해석해 정적 멤버 타입을 구별한다. 동명 변수 및 사용자 클래스는 제외한다. */
    private static boolean httpOwner(Unit unit,Map<String,String> receivers,MethodInvocationTree call,String expected){
        if(!(call.getMethodSelect() instanceof MemberSelectTree))return false;
        String owner=((MemberSelectTree)call.getMethodSelect()).getExpression().toString();String first=owner.split("[.]",2)[0];
        if(receivers.containsKey(owner)||receivers.containsKey(first))return false;
        return unit.resolve(owner).equals(expected)||(owner.indexOf('.')>=0&&(unit.resolve(first)+owner.substring(first.length())).equals(expected));
    }
    /** JDK11+ 문법을 문자열로 식별하므로 JAA 자체의 Java 8 바이너리 의존성을 늘리지 않는다.
     * 직접 URI.create 및 noBody/ofString을 사용한 builder만 채택한다. 헤더, 인증, timeout 등
     * 복합 builder는 평가 순서 및 실제 객체의 영향이 미해결이므로 확정하지 않는다.
     */
    static HttpChain jdkRequest(Unit unit,Map<String,String> receivers,ExpressionTree expression){
        if(!(expression instanceof MethodInvocationTree))return null;
        MethodInvocationTree build=(MethodInvocationTree)expression;if(!callName(build).equals("build")||!build.getArguments().isEmpty())return null;
        MethodInvocationTree node=previousCall(build);if(node==null)return null;
        String verb="GET";ExpressionTree body=null;
        String name=callName(node);
        if(Arrays.asList("GET","DELETE","POST","PUT","method").contains(name)){
            List<? extends ExpressionTree> args=node.getArguments();verb=name;
            if(name.equals("GET")||name.equals("DELETE")){if(!args.isEmpty())return null;}
            else{
                if(name.equals("method")){if(args.size()!=2)return null;verb=stringLiteral(args.get(0));if(verb==null||!verb.matches("GET|HEAD|OPTIONS|POST|PUT|PATCH|DELETE"))return null;}
                else if(args.size()!=1)return null;
                ExpressionTree value=args.get(args.size()-1);if(!(value instanceof MethodInvocationTree))return null;
                MethodInvocationTree publisher=(MethodInvocationTree)value;if(!httpOwner(unit,receivers,publisher,"java.net.http.HttpRequest.BodyPublishers"))return null;
                if(callName(publisher).equals("ofString")&&publisher.getArguments().size()==1)body=publisher.getArguments().get(0);
                else if(!callName(publisher).equals("noBody")||!publisher.getArguments().isEmpty())return null;
            }
            node=previousCall(node);if(node==null)return null;
        }
        ExpressionTree uri;
        if(callName(node).equals("uri")){
            if(node.getArguments().size()!=1)return null;uri=node.getArguments().get(0);node=previousCall(node);
            if(node==null||!node.getArguments().isEmpty())return null;
        }else{if(node.getArguments().size()!=1)return null;uri=node.getArguments().get(0);}
        if(!callName(node).equals("newBuilder")||!httpOwner(unit,receivers,node,"java.net.http.HttpRequest")||!(uri instanceof MethodInvocationTree))return null;
        MethodInvocationTree factory=(MethodInvocationTree)uri;
        if(!callName(factory).equals("create")||factory.getArguments().size()!=1||!httpOwner(unit,receivers,factory,"java.net.URI"))return null;
        return new HttpChain("java.net.http.HttpClient",verb,factory.getArguments().get(0),body,"");
    }
    /** 명시된 표준 BodyHandler만 지원한다. 람다/사용자 핸들러 실행을 추정하지 않는다. */
    static String jdkHandler(Unit unit,Map<String,String> receivers,MethodInvocationTree call){
        if(!(call.getMethodSelect() instanceof MemberSelectTree)||!Arrays.asList("send","sendAsync").contains(callName(call))||call.getArguments().size()!=2)return null;
        if(!"java.net.http.HttpClient".equals(receivers.get(((MemberSelectTree)call.getMethodSelect()).getExpression().toString())))return null;
        ExpressionTree expression=call.getArguments().get(1);if(!(expression instanceof MethodInvocationTree))return null;
        MethodInvocationTree handler=(MethodInvocationTree)expression;
        if(!handler.getArguments().isEmpty()||!httpOwner(unit,receivers,handler,"java.net.http.HttpResponse.BodyHandlers"))return null;
        switch(callName(handler)){case "ofString":return "String";case "ofByteArray":return "byte[]";case "discarding":return "Void";case "ofInputStream":return "InputStream";default:return null;}
    }
    /** Spring 직접 fluent 요청과 JDK의 직접 요청 객체 전송을 동일 의미로 투영한다. */
    static HttpChain httpChain(Unit unit,MethodInvocationTree call,Map<String,String> receivers){
        String handler=jdkHandler(unit,receivers,call);
        if(handler!=null){HttpChain request=jdkRequest(unit,receivers,call.getArguments().get(0));if(request!=null)return new HttpChain(request.type,request.verb,request.address,request.body,handler);}
        if(!callName(call).equals("retrieve")||!call.getArguments().isEmpty())return null;
        MethodInvocationTree node=previousCall(call),body=null;if(node==null)return null;
        if(Arrays.asList("body","bodyValue").contains(callName(node))){if(node.getArguments().size()!=1)return null;body=node;node=previousCall(node);}
        if(node==null||!callName(node).equals("uri")||node.getArguments().size()!=1)return null;MethodInvocationTree uri=node,verb=previousCall(uri);
        if(verb==null||!verb.getArguments().isEmpty()||!Arrays.asList("get","post","put","patch","delete","head","options").contains(callName(verb))||!(verb.getMethodSelect() instanceof MemberSelectTree))return null;
        String type=receivers.get(((MemberSelectTree)verb.getMethodSelect()).getExpression().toString());
        if(!Arrays.asList("org.springframework.web.client.RestClient","org.springframework.web.reactive.function.client.WebClient").contains(type))return null;
        if(body!=null&&(!Arrays.asList("post","put","patch").contains(callName(verb))||!(type.endsWith(".RestClient")&&callName(body).equals("body")||type.endsWith(".WebClient")&&callName(body).equals("bodyValue"))))return null;
        return new HttpChain(type,callName(verb).toUpperCase(Locale.ROOT),uri.getArguments().get(0),body==null?null:body.getArguments().get(0),"",verb,uri);
    }
    static boolean candidate(Unit unit,MethodInvocationTree call,Map<String,String> receivers){
        if(httpChain(unit,call,receivers)!=null)return true;
        if(!(call.getMethodSelect() instanceof MemberSelectTree))return false;
        MemberSelectTree select=(MemberSelectTree)call.getMethodSelect();
        String type=receivers.get(select.getExpression().toString()),name=select.getIdentifier();
        return type!=null&&(SinkCatalog.urlArgument(type,name)||type.equals("java.net.http.HttpClient")&&Arrays.asList("send","sendAsync").contains(name));
    }
    enum Scheme { HTTP, HTTPS, UNKNOWN }
    static Scheme scheme(String value){return value==null?Scheme.UNKNOWN:value.regionMatches(true,0,"http://",0,7)?Scheme.HTTP:value.regionMatches(true,0,"https://",0,8)?Scheme.HTTPS:Scheme.UNKNOWN;}
    /** 주소 후보에는 안전한 호스트와 경로만 남긴다. URI 구문 해석은 네트워크에 접근하지 않는다. */
    static String safeAddress(String value){
        if(scheme(value)==Scheme.UNKNOWN||value.length()>4096)return "";
        try{
            java.net.URI uri=java.net.URI.create(value);
            String host=uri.getHost();
            if(host==null||!host.matches("[A-Za-z0-9.-]{1,253}")||!RouteSafety.safe(host,253)
                    ||!RouteSafety.safeFeignSegments(host)||uri.getPort()>65535)return "";
            String path=Objects.toString(uri.getRawPath(),"");
            if(!path.matches("(?:/[A-Za-z][A-Za-z0-9._-]{0,30})*/?")
                    ||!RouteSafety.safe(path,256)||!RouteSafety.safeFeignSegments(path)
                    ||path.matches(".*[A-Z]{3,}[_-][A-Z]{3,}.*")
                    ||path.matches("(?i).*(secret|token|password|credential|api[-_]?key|authorization).*")
                    ||path.chars().filter(Character::isDigit).limit(5).count()==5)return "";
            return uri.getScheme().toLowerCase(Locale.ROOT)+"://"+host+(uri.getPort()<0?"":":"+uri.getPort())+path;
        }catch(IllegalArgumentException invalid){return "";}
    }
    static boolean restOperations(String owner){
        return Arrays.asList("org.springframework.web.client.RestTemplate","org.springframework.web.client.RestOperations").contains(owner);
    }
    static String restVerb(String name){
        switch(name){
            case "getForObject":case "getForEntity":return "GET";
            case "postForObject":case "postForEntity":return "POST";
            case "patchForObject":return "PATCH";
            case "put":return "PUT";
            case "delete":return "DELETE";
            case "headForHeaders":return "HEAD";
            case "optionsForAllow":return "OPTIONS";
            default:return "";
        }
    }
    static ExpressionTree uriValue(Unit unit,Map<String,String> receivers,ExpressionTree expression){
        ExpressionTree value=PathValueSemantics.unwrap(expression);
        if(value instanceof MethodInvocationTree){
            MethodInvocationTree call=(MethodInvocationTree)value;
            if(callName(call).equals("create")&&call.getArguments().size()==1&&httpOwner(unit,receivers,call,"java.net.URI"))
                return call.getArguments().get(0);
        }
        return expression;
    }
    static Scheme urlConstructor(List<? extends ExpressionTree> args,StaticStrings strings){
        if(args.size()==1)return scheme(strings.get(args.get(0)));
        if(args.size()==2||args.size()==3){
            Scheme absolute=scheme(strings.get(args.get(1)));
            if(absolute!=Scheme.UNKNOWN&&(args.size()==2||args.get(0) instanceof LiteralTree&&((LiteralTree)args.get(0)).getValue()==null))return absolute;
        }
        // URL(String protocol, String host, String file), with optional port/handler.
        // The URL(URL context, String spec, URLStreamHandler handler) overload has
        // no statically known String first argument in this bounded evaluator.
        if(args.size()>=3&&args.size()<=5){String protocol=strings.get(args.get(0));if("http".equalsIgnoreCase(protocol))return Scheme.HTTP;if("https".equalsIgnoreCase(protocol))return Scheme.HTTPS;}
        return Scheme.UNKNOWN;
    }
}

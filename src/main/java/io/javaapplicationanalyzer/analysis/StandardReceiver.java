package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Locale;
import java.util.function.Function;
import java.util.function.Predicate;

/** One structural recognition contract for standard static receiver chains.
 * A qualified expression is a type only when its leftmost name is not bound
 * as a value and the shared lexical resolver confirms the declaration. */
final class StandardReceiver {
    enum Factory { NONE, RUNTIME, BASE64_ENCODER }
    enum StringBytes { DEFAULT, CHARSET, NAME }
    static final String CHARSET="java.nio.charset.Charset",CHARSET_CONSTANTS="java.nio.charset.StandardCharsets";
    private StandardReceiver(){}
    static String qualifiedName(ExpressionTree expression){
        // Qualified standard names have a bounded number of components.
        // Build once rather than recursively allocating intermediate prefixes.
        Deque<String> parts=new ArrayDeque<>();
        while(expression instanceof MemberSelectTree){
            if(parts.size()>=64)return null;
            MemberSelectTree member=(MemberSelectTree)expression;
            parts.addFirst(member.getIdentifier());expression=member.getExpression();
        }
        if(!(expression instanceof IdentifierTree))return null;
        parts.addFirst(((IdentifierTree)expression).getName());
        return String.join(".",parts);
    }
    static String staticType(ExpressionTree expression,Predicate<String> bound,Function<String,String> resolve){
        String name=qualifiedName(expression);if(name==null)return null;
        int dot=name.indexOf('.');String root=dot<0?name:name.substring(0,dot);
        if(bound.test(root)||bound.test(name))return null;
        return resolve.apply(name);
    }
    static Factory factory(ExpressionTree expression,Predicate<String> bound,Function<String,String> resolve){
        if(!(expression instanceof MethodInvocationTree))return Factory.NONE;
        MethodInvocationTree call=(MethodInvocationTree)expression;
        if(!call.getArguments().isEmpty()||!call.getTypeArguments().isEmpty()||!(call.getMethodSelect() instanceof MemberSelectTree))return Factory.NONE;
        MemberSelectTree method=(MemberSelectTree)call.getMethodSelect();
        String name=method.getIdentifier();
        boolean runtime=name.equals("getRuntime");
        boolean base64=name.equals("getEncoder")||name.equals("getUrlEncoder")||name.equals("getMimeEncoder");
        if(!runtime&&!base64)return Factory.NONE;
        String owner=staticType(method.getExpression(),bound,resolve);
        if(runtime&&"java.lang.Runtime".equals(owner))return Factory.RUNTIME;
        if(base64&&"java.util.Base64".equals(owner))return Factory.BASE64_ENCODER;
        return Factory.NONE;
    }
    /** 정적 타입 해석과 값 전파에서 같은 표준 호출 시그니처를 사용한다. */
    static StringBytes stringBytes(MethodInvocationTree call,String receiver,String argumentType){
        if(!"java.lang.String".equals(receiver)||!call.getTypeArguments().isEmpty()||!(call.getMethodSelect() instanceof MemberSelectTree)
                ||!((MemberSelectTree)call.getMethodSelect()).getIdentifier().equals("getBytes"))return null;
        if(call.getArguments().isEmpty())return StringBytes.DEFAULT;
        if(call.getArguments().size()!=1)return null;
        if(CHARSET.equals(argumentType))return StringBytes.CHARSET;
        return "java.lang.String".equals(argumentType)?StringBytes.NAME:null;
    }
    static boolean charsetField(String name){return name.matches("US_ASCII|ISO_8859_1|UTF_8|UTF_16BE|UTF_16LE|UTF_16");}
    static boolean standardCharsetName(String name){
        return name!=null&&name.toUpperCase(Locale.ROOT).matches("US-ASCII|ISO-8859-1|UTF-8|UTF-16BE|UTF-16LE|UTF-16");
    }
    static boolean base64Encoding(MethodInvocationTree call,String name){
        return call.getTypeArguments().isEmpty()&&call.getArguments().size()==1&&"encodeToString".equals(name);
    }
}

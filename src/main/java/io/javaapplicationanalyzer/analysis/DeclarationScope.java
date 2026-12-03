package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;
import io.javaapplicationanalyzer.model.FindingScope;
import java.util.ArrayList;
import java.util.List;

/** AST 선언을 정책 범위 모델로 변환한다. 타입 주석·값·본문을 복사하지 않는다. */
final class DeclarationScope {
    private DeclarationScope(){}

    /** 타입의 소스 표기를 사용하되 주석과 공백에 의해 예외 대상이 달라지지 않게 한다. */
    static FindingScope of(String file,String className,MethodTree method){
        if(method==null)return new FindingScope(file,className,"");
        List<String> types=new ArrayList<>();
        for(VariableTree parameter:method.getParameters()){
            String value=type(parameter.getType(),0);
            if(value==null)return new FindingScope(file,className,"");
            types.add(value);
        }
        return new FindingScope(file,className,method.getName()+"("+String.join(",",types)+")");
    }

    /** 허용된 타입 노드만 구조적으로 읽는다. 미지원 구문을 임의 문자열로 확정하지 않는다. */
    static String type(Tree tree,int depth){
        if(tree==null||depth>32)return null;
        switch(tree.getKind()){
            case IDENTIFIER:return ((IdentifierTree)tree).getName().toString();
            case PRIMITIVE_TYPE:return tree.toString();
            case MEMBER_SELECT:{MemberSelectTree member=(MemberSelectTree)tree;String owner=type(member.getExpression(),depth+1);return owner==null?null:owner+"."+member.getIdentifier();}
            case ANNOTATED_TYPE:return type(((AnnotatedTypeTree)tree).getUnderlyingType(),depth+1);
            case ARRAY_TYPE:{String value=type(((ArrayTypeTree)tree).getType(),depth+1);return value==null?null:value+"[]";}
            case PARAMETERIZED_TYPE:{ParameterizedTypeTree p=(ParameterizedTypeTree)tree;String name=type(p.getType(),depth+1);if(name==null)return null;List<String> args=new ArrayList<>();for(Tree arg:p.getTypeArguments()){String value=type(arg,depth+1);if(value==null)return null;args.add(value);}return name+"<"+String.join(",",args)+">";}
            case UNBOUNDED_WILDCARD:return "?";
            case EXTENDS_WILDCARD:case SUPER_WILDCARD:{String bound=type(((WildcardTree)tree).getBound(),depth+1);return bound==null?null:(tree.getKind()==Tree.Kind.EXTENDS_WILDCARD?"? extends ":"? super ")+bound;}
            default:return null;
        }
    }
}

package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;
import java.util.*;

/** Stable declaration keys shared by the index and independent scope census. */
final class DeclarationIdentity {
    private DeclarationIdentity(){}
    static String method(String file,String pkg,String local,MethodTree method){
        List<String> parameters=new ArrayList<>();
        for(VariableTree parameter:method.getParameters())parameters.add(parameter.getType()==null?"<unresolved-local-type>":parameter.getType().toString());
        return file+" / "+pkg+"."+local+"."+method.getName()+"("+String.join(",",parameters)+")";
    }
}

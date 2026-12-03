package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;
import java.util.*;

/** Evaluation-time argument binding. A later side effect cannot retroactively
 * change the passed runtime class or publish a restriction to a rebound local. */
final class ArgumentBinding {
    final String name,declaredType;
    final Object revision,runtimeType;
    private ArgumentBinding(String name,String declaredType,Object revision,Object runtimeType){this.name=name;this.declaredType=declaredType;this.revision=revision;this.runtimeType=runtimeType;}
    static ArgumentBinding capture(FlowPath<?> path,ExpressionTree expression){
        if(path==null||expression==null)return null;
        ExpressionTree direct=PathValueSemantics.unwrap(expression);
        BooleanSemantics.FlagRef flag=BooleanSemantics.flagRef(direct);
        String name=direct instanceof IdentifierTree?((IdentifierTree)direct).getName():flag!=null&&"boolean".equals(path.receivers.get(flag.name))?flag.name:null;
        if(name==null||!path.locals.contains(name)||path.receivers.get(name)==null)return null;
        Object runtime=direct instanceof IdentifierTree&&!RuntimeTypeRelations.primitive(path.receivers.get(name))?path.runtimeTypes.get(name):null;
        return new ArgumentBinding(name,path.receivers.get(name),path.bindingRevision(name),runtime);
    }
    boolean unchanged(FlowPath<?> path){return path!=null&&path.locals.contains(name)&&path.bindingRevision(name)==revision;}
    static boolean[] projectable(List<? extends ExpressionTree> sites,List<ArgumentBinding> captured,FlowPath<?> path,int directFormals){
        boolean[] safe=CallInputFacts.stableSuffix(sites);
        if(captured.size()==sites.size())for(int i=0;i<safe.length;i++){
            ArgumentBinding binding=captured.get(i);
            if(binding!=null)safe[i]=binding.unchanged(path);
            // No captured local is not positive evidence of a stable local.
            else if(PathValueSemantics.unwrap(sites.get(i)) instanceof IdentifierTree)safe[i]=false;
        }
        for(int i=Math.max(0,directFormals);i<safe.length;i++)safe[i]=false;
        return safe;
    }
}

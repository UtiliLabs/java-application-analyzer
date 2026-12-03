package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;
import io.javaapplicationanalyzer.model.*;
import java.util.*;

/** Census of explicit type/member declarations directly from the normalized parser tree.
 * Independent of index admission, symbol emission and the business analyzers. */
final class DeclarationCensus {
    private final Map<String,Integer> expected=new HashMap<>();
    private boolean bounded=true;
    private void add(String id){if(expected.size()>=100000&&!expected.containsKey(id)){bounded=false;return;}expected.merge(id,1,Integer::sum);}
    void enumerate(String file,CompilationUnitTree unit){
        String pkg=unit.getPackageName()==null?"":unit.getPackageName().toString();
        for(Tree tree:unit.getTypeDecls())if(tree instanceof ClassTree)visit(file,pkg,"",(ClassTree)tree,0);else bounded=false;
    }
    private void visit(String file,String pkg,String enclosing,ClassTree type,int depth){
        if(depth>16||expected.size()>=100000){bounded=false;return;}
        String local=enclosing.isEmpty()?type.getSimpleName():enclosing+"."+type.getSimpleName();
        String fq=pkg.isEmpty()?local:pkg+"."+local;
        String typeId=StableId.of("SYMBOL",file,fq,"TYPE");add(typeId);
        for(Tree member:type.getMembers()){
            if(member instanceof ClassTree)visit(file,pkg,local,(ClassTree)member,depth+1);
            else if(member instanceof VariableTree)add(StableId.of("SYMBOL",typeId,"FIELD",((VariableTree)member).getName()));
            else if(member instanceof MethodTree){
                MethodTree method=(MethodTree)member;
                String id=StableId.of("SYMBOL",DeclarationIdentity.method(file,pkg,local,method));add(id);
                for(int i=0;i<method.getParameters().size();i++)add(StableId.of("SYMBOL",id,"PARAMETER",Integer.toString(i)));
            }
        }
    }
    AnalysisCoverage.Entry reconcile(List<SymbolFact> symbols,boolean inputsComplete){
        Map<String,Integer> remaining=new HashMap<>(expected);long problems=0,expectedCount=0;
        for(int count:expected.values()){expectedCount+=count;if(count>1)problems+=count-1;}
        for(SymbolFact symbol:symbols){
            Integer count=remaining.get(symbol.id);
            if(count==null||count==0)problems++;
            else remaining.put(symbol.id,count-1);
            if(symbol.confidence!=Confidence.CONFIRMED)problems++;
        }
        for(int count:remaining.values())problems+=count;
        boolean known=inputsComplete&&bounded;
        return new AnalysisCoverage.Entry(AnalysisCoverage.Stage.DECLARATION,
            known&&problems==0?AnalysisCoverage.State.COMPLETE:AnalysisCoverage.State.PARTIAL,
            known?expectedCount:null,symbols.size(),problems,"explicitMemberSymbols",
            known?"PARSED_DECLARATIONS_RECONCILED":"DECLARATION_ENUMERATION_INCOMPLETE");
    }
}

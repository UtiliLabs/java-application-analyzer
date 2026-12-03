package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.config.Settings;
import io.javaapplicationanalyzer.model.*;
import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;
import java.util.*;

/** Independently enumerate SQL declaration sites, including unparseable text and
 * unsupported providers. A successful SQL parse is evaluation evidence, never
 * the source of the expected denominator. Instance belongs to one scan. */
final class SqlRuleCoverage {
    static final String SUBSTITUTION="SQL_DYNAMIC", UNBOUNDED="SQL_UNBOUNDED", INPUT="SQL_INPUT";
    private final Map<String,Set<String>> expected=new TreeMap<>();
    private final Set<String> incomplete=new HashSet<>();
    private final Set<Tree> syntax=Collections.newSetFromMap(new IdentityHashMap<Tree,Boolean>());
    SqlRuleCoverage(){reset();}
    void reset(){expected.clear();expected.put(SUBSTITUTION,new TreeSet<>());expected.put(INPUT,new TreeSet<>());expected.put(UNBOUNDED,new TreeSet<>());incomplete.clear();syntax.clear();}
    static final class Target {
        private final String declaration,evidence;
        private final boolean mapper;
        Target(String declaration,String evidence,boolean mapper){this.declaration=declaration;this.evidence=evidence;this.mapper=mapper;}
        RuleSiteFact fact(String rule,RuleSiteFact.State state){return new RuleSiteFact(rule,declaration,"DECLARATION",evidence,state);}
        List<String> rules(){return mapper?Arrays.asList(SUBSTITUTION,UNBOUNDED,INPUT):Collections.singletonList(UNBOUNDED);}
        void evaluate(SemanticEntry row,Settings settings,boolean substitutionComplete,boolean sqlComplete){
            row.sqlDeclarationComplete=sqlComplete;
            for(String rule:rules()){
                if(rule.equals(INPUT)){row.mapperInputTarget=this;row.mapperTextComplete=substitutionComplete;continue;}
                boolean complete=rule.equals(SUBSTITUTION)?substitutionComplete:sqlComplete;
                RuleSiteFact site=fact(rule,!settings.enabled(rule)?RuleSiteFact.State.DISABLED:complete?RuleSiteFact.State.EVALUATED:RuleSiteFact.State.UNRESOLVED);
                row.ruleSites.merge(site.id,site,RuleSiteFact::merge);
            }
        }
    }
    Target declare(Tree node,String declaration,String evidence,boolean mapper){if(node!=null)syntax.add(node);Target target=new Target(declaration,evidence,mapper);
        for(String rule:target.rules())if(!expected.get(rule).add(target.fact(rule,RuleSiteFact.State.UNRESOLVED).id))incomplete.add(rule);
        return target;
    }
    void incomplete(String rule){incomplete.add(rule);}
    void incompleteAll(){incomplete.addAll(expected.keySet());}
    boolean registered(Tree tree){return syntax.contains(tree);}
    Map<String,RuleScopeProof> proofs(String scope,boolean inputComplete){Map<String,RuleScopeProof> result=new TreeMap<>();for(Map.Entry<String,Set<String>> e:expected.entrySet())result.put(e.getKey(),new RuleScopeProof(e.getKey(),scope,e.getValue(),inputComplete&&!incomplete.contains(e.getKey())));return Collections.unmodifiableMap(result);}
    /** No literal evaluation here. Audit skipped syntax (including initializers,
     * lambdas, repeatable/provider annotations and method references) separately. */
    void auditJava(List<JavaDeclarationIndex.Type> types){
        Set<JavaDeclarationIndex.Unit> visited=Collections.newSetFromMap(new IdentityHashMap<JavaDeclarationIndex.Unit,Boolean>());
        for(JavaDeclarationIndex.Type type:types)if(visited.add(type.u)){
            Deque<Tree> pending=new ArrayDeque<>();pending.add(type.u.tree);Set<Tree> seen=Collections.newSetFromMap(new IdentityHashMap<Tree,Boolean>());
            while(!pending.isEmpty()){
                if(Thread.currentThread().isInterrupted())throw new java.util.concurrent.CancellationException();
                Tree node=pending.removeFirst();if(!seen.add(node)||node instanceof ImportTree)continue;
                if(!registered(node)){
                    if(node instanceof AnnotationTree){String name=type.u.name(((AnnotationTree)node).getAnnotationType());
                        if(SqlDeclarationAnalyzer.possibleMapperAnnotation(name)||name.equals("org.apache.ibatis.annotations.Lang")||name.equals("Lang"))incompleteAll();
                        else if(name.endsWith(".Query")||name.endsWith(".NamedQuery")||name.endsWith(".NamedNativeQuery")||name.endsWith(".NamedQueries")||name.endsWith(".NamedNativeQueries")||Arrays.asList("Query","NamedQuery","NamedNativeQuery","NamedQueries","NamedNativeQueries").contains(name))incomplete(UNBOUNDED);
                    }else if(node instanceof MethodInvocationTree){ExpressionTree select=((MethodInvocationTree)node).getMethodSelect();String name=select instanceof MemberSelectTree?((MemberSelectTree)select).getIdentifier().toString():select.toString();
                        if(SqlDeclarationAnalyzer.possibleJdbcMethod(name)||Arrays.asList("createQuery","createNativeQuery","createNamedQuery","createMutationQuery","createSelectionQuery").contains(name))incomplete(UNBOUNDED);
                    }else if(node.getKind().name().contains("REFERENCE"))incomplete(UNBOUNDED);
                }
                pending.addAll(node.children());
            }
        }
    }
}

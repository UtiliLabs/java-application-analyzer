package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.JavaDeclarationIndex.Type;
import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;
import io.javaapplicationanalyzer.config.Settings;
import io.javaapplicationanalyzer.model.*;
import java.util.*;
import java.util.function.Function;
import java.util.function.ToIntFunction;

/** MyBatis annotation and direct JDBC declaration analyzer. Target discovery
 * consumes the shared declaration/lexical index; value evaluation is a separate
 * phase through the common constant-resolution port. */
final class SqlDeclarationAnalyzer {
    private static final List<String> MAPPER=Collections.unmodifiableList(Arrays.asList("Select","Insert","Update","Delete","SelectProvider","InsertProvider","UpdateProvider","DeleteProvider"));
    static boolean possibleJdbcMethod(String name){return JdbcApi.possibleSqlArgument(name);}
    static boolean possibleMapperAnnotation(String name){String simple=name.substring(name.lastIndexOf('.')+1);if(MAPPER.contains(simple))return true;for(String mapper:MAPPER)if(name.endsWith("."+mapper+".List")||name.equals(mapper+".List"))return true;return false;}
    private static final class Target {
        final Tree node;final String key,origin;final boolean mapper,provider;
        final List<? extends ExpressionTree> expressions;final SqlRuleCoverage.Target coverage;
        Target(Tree node,String key,String origin,boolean mapper,boolean provider,List<? extends ExpressionTree> expressions,SqlRuleCoverage.Target coverage){this.node=node;this.key=key;this.origin=origin;this.mapper=mapper;this.provider=provider;this.expressions=expressions;this.coverage=coverage;}
    }
    private final Settings settings;
    private final SqlRuleCoverage coverage;
    private final DdlCatalog ddl;
    SqlDeclarationAnalyzer(Settings settings,SqlRuleCoverage coverage,DdlCatalog ddl){this.settings=settings;this.coverage=coverage;this.ddl=ddl;}
    List<SemanticEntry> analyze(Type type,MethodTree method,String methodKey,String semanticKey,Function<MethodInvocationTree,String> receiverType,ToIntFunction<MethodInvocationTree> ordinal,java.util.function.BiFunction<Tree,ExpressionTree,String> constant){
        List<Target> targets=new ArrayList<>();
        for(String name:MAPPER){AnnotationTree annotation=type.u.ann(method.getModifiers(),"org.apache.ibatis.annotations."+name);if(annotation==null)continue;
            String key=semanticKey+":"+name;targets.add(new Target(annotation,key,"@"+name,true,name.endsWith("Provider"),AnnotationValues.elements(AnnotationValues.argument(annotation,"value")),coverage.declare(annotation,StableId.of("SQL",key),type.u.loc(annotation),true)));
        }
        if(method.getBody()!=null)new TreeScanner<Void,Void>(){
            @Override public Void visitClass(ClassTree node,Void n){return null;}
            @Override public Void visitLambdaExpression(LambdaExpressionTree node,Void n){return null;}
            @Override public Void visitMethodInvocation(MethodInvocationTree call,Void n){
                if(call.getMethodSelect() instanceof MemberSelectTree&&!call.getArguments().isEmpty()){
                    String owner=receiverType.apply(call),name=((MemberSelectTree)call.getMethodSelect()).getIdentifier();
                    if(JdbcApi.sqlArgument(owner,name)){String key=semanticKey+":SQL:"+ordinal.applyAsInt(call);targets.add(new Target(call,key,owner+"."+name,false,false,Collections.singletonList(call.getArguments().get(0)),coverage.declare(call,StableId.of("SQL",key),type.u.loc(call),false)));}
                }return super.visitMethodInvocation(call,n);
            }
        }.scan(method.getBody(),null);
        List<SemanticEntry> result=new ArrayList<>();FindingScope scope=DeclarationScope.of(type.u.file.relativePath,type.fq,method);
        for(Target target:targets){
            StringJoiner parts=new StringJoiner(" ");boolean known=!target.provider&&!target.expressions.isEmpty();
            if(known)for(ExpressionTree expression:target.expressions){String value=constant.apply(target.node,expression);if(value==null){known=false;break;}parts.add(value);}
            SemanticEntry row=SqlSourceAnalyzer.statementEntry(settings,type.fq+"."+method.getName(),methodKey,target.key,type.u.loc(target.node),target.origin,known?parts.toString():null,target.mapper,scope,SqlLexicalInput.BindStyle.MYBATIS_OR_JDBC,target.coverage,type.u.module,ddl);row.sqlCallSite=target.node instanceof MethodInvocationTree;result.add(row);
        }
        return result;
    }
}

package io.javaapplicationanalyzer.analysis.syntax;

import com.github.javaparser.*;
import com.github.javaparser.ast.*;
import com.github.javaparser.ast.body.*;
import com.github.javaparser.ast.comments.Comment;
import com.github.javaparser.ast.expr.*;
import com.github.javaparser.ast.stmt.*;
import com.github.javaparser.ast.type.*;
import com.github.javaparser.ast.nodeTypes.*;
import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;
import io.javaapplicationanalyzer.analysis.syntax.Syntax.Tree.Kind;
import java.io.IOException;
import java.lang.reflect.Proxy;
import java.util.*;
import java.util.concurrent.CancellationException;

/** Maps parser nodes, never regenerated Java source, to the existing semantic engine's syntax boundary. */
public final class ParserAdapter {
    private static final int MAX_AST_DEPTH = 256;
    private final List<Integer> starts=new ArrayList<>();
    private final String source;
    private int count, depth;
    private ParserAdapter(String source){this.source=source;starts.add(0);for(int i=0;i<source.length();i++){char c=source.charAt(i);if(c=='\r'){if(i+1<source.length()&&source.charAt(i+1)=='\n')i++;starts.add(i+1);}else if(c=='\n')starts.add(i+1);}}
    public static CompilationUnitTree parse(String source)throws IOException{
        if(Thread.currentThread().isInterrupted())throw new CancellationException();
        validateUnicodeEscapes(source);
        checkDelimiterDepth(source);
        ParserConfiguration config=new ParserConfiguration().setLanguageLevel(ParserConfiguration.LanguageLevel.JAVA_21).setPreprocessUnicodeEscapes(true).setTabSize(1);
        ParseResult<CompilationUnit> result=new JavaParser(config).parse(source);
        CompilationUnit unit=result.getResult().orElseThrow(()->new IOException("syntax"));
        if(!result.isSuccessful()&&!validLambdaParameterLocations(unit,result.getProblems()))throw new IOException("syntax");
        ParserAdapter adapter=new ParserAdapter(source);
        try{return (CompilationUnitTree)adapter.convert(unit);}catch(IllegalArgumentException e){throw new IOException("syntax or limit",e); }
    }

    /** 기존 AST 깊이 상한을 넘는 괄호 중첩은 파서의 재귀 진입 전에 거부한다. */
    private static void checkDelimiterDepth(String source) throws IOException {
        int potential = 0;
        for (int i = 0; i < source.length() && potential <= MAX_AST_DEPTH; i++) {
            char ch = source.charAt(i);
            // 유니코드 이스케이프가 괄호로 번역될 수 있으므로 실제 토큰을 확인한다.
            if (ch == '\\' && i + 1 < source.length() && source.charAt(i + 1) == 'u') {
                potential = MAX_AST_DEPTH + 1;
            } else if (ch == '(' || ch == '[' || ch == '{') potential++;
        }
        if (potential <= MAX_AST_DEPTH) return;
        try (Provider input = new UnicodeEscapeProcessingProvider(Providers.provider(source))) {
            GeneratedJavaParserTokenManager lexer = new GeneratedJavaParserTokenManager(new SimpleCharStream(input));
            lexer.setStoreTokens(false);
            int depth = 0, tokens = 0;
            for (Token token = lexer.getNextToken(); token.kind != GeneratedJavaParserConstants.EOF; token = lexer.getNextToken()) {
                if ((++tokens & 1023) == 0 && Thread.currentThread().isInterrupted()) throw new CancellationException();
                switch (token.kind) {
                    case GeneratedJavaParserConstants.LPAREN:
                    case GeneratedJavaParserConstants.LBRACE:
                    case GeneratedJavaParserConstants.LBRACKET:
                        if (++depth > MAX_AST_DEPTH) throw new IOException("AST depth limit");
                        break;
                    case GeneratedJavaParserConstants.RPAREN:
                    case GeneratedJavaParserConstants.RBRACE:
                    case GeneratedJavaParserConstants.RBRACKET:
                        if (depth > 0) depth--;
                        break;
                    default:
                        break;
                }
            }
        } catch (TokenMgrException ex) {
            throw new IOException("Java lexical input",ex);
        }
    }
    /** JavaParser 3.27.1은 일부 초기화식에서 람다 매개변수보다 바깥 변수 선언을 먼저 검사한다.
     * 해당 진단의 토큰이 합법적인 람다 매개변수 타입과 일치하는 경우만 허용한다. */
    private static boolean validLambdaParameterLocations(CompilationUnit unit,List<Problem> problems){
        for(Problem problem:problems)
            if(problem.getCause().isPresent()||!problem.getMessage().equals("\"var\" is not allowed here."))return false;

        Set<JavaToken> lambdaTypes=Collections.newSetFromMap(new IdentityHashMap<JavaToken,Boolean>());
        for(LambdaExpr lambda:unit.findAll(LambdaExpr.class)){
            if(Thread.currentThread().isInterrupted())throw new CancellationException();
            if(!lambda.isEnclosingParameters()||lambda.getParameters().stream().anyMatch(p->!p.getType().isVarType()||p.isVarArgs()))continue;
            for(Parameter parameter:lambda.getParameters())
                parameter.getType().getTokenRange().ifPresent(range->lambdaTypes.add(range.getBegin()));
        }
        for(Problem problem:problems)
            if(!problem.getLocation().isPresent()||!lambdaTypes.contains(problem.getLocation().get().getBegin()))return false;
        return true;
    }
    /** Validate malformed eligible Unicode escapes (including comments). JavaParser handles translation and range mapping. */
    private static void validateUnicodeEscapes(String source)throws IOException{
        int slashes=0;boolean translated=false;
        for(int i=0;i<source.length();i++){
            char c=source.charAt(i);boolean escape=false;
            if(c=='\\'&&(translated||slashes%2==0)&&i+1<source.length()&&source.charAt(i+1)=='u'){
                int j=i+1;while(j<source.length()&&source.charAt(j)=='u')j++;
                if(j+4>source.length())throw new IOException("unicode escape");int value=0;
                for(int k=j;k<j+4;k++){char h=source.charAt(k);int v=h>='0'&&h<='9'?h-'0':h>='a'&&h<='f'?h-'a'+10:h>='A'&&h<='F'?h-'A'+10:-1;if(v<0)throw new IOException("unicode escape");value=value*16+v;}
                c=(char)value;i=j+3;escape=true;
            }
            slashes=c=='\\'?slashes+1:0;translated=escape;
        }
    }
    private long offset(Node n){if(n==null||!n.getRange().isPresent())return -1;Position p=n.getRange().get().begin;return p.line>0&&p.line<=starts.size()?starts.get(p.line-1)+p.column-1:-1;}
    /** 연관 주석만 사용한다. 여백으로 분리되거나 이전 선언 끝에 붙은 일반 주석은 제외한다. */
    private String doc(Node n){
        if(!(n instanceof BodyDeclaration||n instanceof Parameter))return "";
        if(n instanceof NodeWithJavadoc){
            Optional<com.github.javaparser.ast.comments.JavadocComment> doc=((NodeWithJavadoc<?>)n).getJavadocComment();
            if(doc.isPresent())return doc.get().getContent();
        }
        Optional<Comment> attached=n.getComment();
        if(!attached.isPresent()||!attached.get().getRange().isPresent()||!n.getRange().isPresent())return "";
        Comment comment=attached.get();
        Range range=comment.getRange().get();
        if(range.end.line+1!=n.getRange().get().begin.line)return "";
        long first=offset(comment);
        if(first<0||first>source.length()||range.begin.line>starts.size())return "";
        for(int i=starts.get(range.begin.line-1);i<first;i++)if(!Character.isWhitespace(source.charAt(i)))return "";
        return comment.getContent();
    }
    private static String print(Node n){return n.toString();}
    @SuppressWarnings("unchecked") private <T extends Tree>T make(Class<T> api,Kind kind,Node n,String text,Object... properties){
        if(++count>500000)throw new IllegalArgumentException("node limit");if(Thread.currentThread().isInterrupted())throw new CancellationException();
        Map<String,Object> values=new LinkedHashMap<>();List<Tree> kids=new ArrayList<>();Set<Tree> seen=Collections.newSetFromMap(new IdentityHashMap<Tree,Boolean>());
        for(int i=0;i<properties.length;i+=2){Object value=properties[i+1];if(value instanceof List)value=Collections.unmodifiableList(new ArrayList<>((List<?>)value));values.put((String)properties[i],value);if(value instanceof Tree&&seen.add((Tree)value))kids.add((Tree)value);else if(value instanceof List)for(Object x:(List<?>)value)if(x instanceof Tree&&seen.add((Tree)x))kids.add((Tree)x);}
        long start=offset(n),line=n!=null&&n.getRange().isPresent()?n.getRange().get().begin.line:-1;String comment=doc(n);
        List<Tree> children=Collections.unmodifiableList(kids);
        return (T)Proxy.newProxyInstance(Syntax.class.getClassLoader(),new Class<?>[]{api},(proxy,m,args)->{
            String name=m.getName();switch(name){case "getKind":return kind;case "children":return children;case "offset":return start;case "line":return line;case "doc":return comment;case "toString":return text;case "hashCode":return System.identityHashCode(proxy);case "equals":return proxy==args[0];default:if(!values.containsKey(name))throw new IllegalStateException("missing AST property: "+name);return values.get(name);}
        });
    }
    private <T extends Tree>T node(Class<T> api,Kind kind,Node n,Object... properties){return make(api,kind,n,print(n),properties);}
    private IdentifierTree id(Node n,String s){return make(IdentifierTree.class,Kind.IDENTIFIER,n,s,"getName",s);}
    private ExpressionTree name(Node n,String s){int i=s.lastIndexOf('.');return i<0?id(n,s):make(MemberSelectTree.class,Kind.MEMBER_SELECT,n,s,"getExpression",name(n,s.substring(0,i)),"getIdentifier",s.substring(i+1));}
    private ModifiersTree mods(Node n,boolean recordField){Set<io.javaapplicationanalyzer.analysis.syntax.Syntax.Modifier> flags=EnumSet.noneOf(io.javaapplicationanalyzer.analysis.syntax.Syntax.Modifier.class);if(n instanceof NodeWithModifiers)for(com.github.javaparser.ast.Modifier m:((NodeWithModifiers<?>)n).getModifiers())try{flags.add(io.javaapplicationanalyzer.analysis.syntax.Syntax.Modifier.valueOf(m.getKeyword().name()));}catch(IllegalArgumentException ignored){}if(recordField){flags.add(io.javaapplicationanalyzer.analysis.syntax.Syntax.Modifier.PRIVATE);flags.add(io.javaapplicationanalyzer.analysis.syntax.Syntax.Modifier.FINAL);}List<Tree> annotations=n instanceof NodeWithAnnotations?list(((NodeWithAnnotations<?>)n).getAnnotations()):Collections.emptyList();return make(ModifiersTree.class,Kind.MODIFIERS,n,"","getFlags",Collections.unmodifiableSet(flags),"getAnnotations",annotations);}
    private List<Tree> list(Iterable<? extends Node> ns){List<Tree> out=new ArrayList<>();for(Node n:ns)out.addAll(expand(n));return out;}
    private List<Tree> expand(Node n){if(n instanceof FieldDeclaration){List<Tree> r=new ArrayList<>();for(VariableDeclarator v:((FieldDeclaration)n).getVariables())r.add(variable(v,(FieldDeclaration)n));return r;}if(n instanceof VariableDeclarationExpr){List<Tree> r=new ArrayList<>();for(VariableDeclarator v:((VariableDeclarationExpr)n).getVariables())r.add(variable(v,n));return r;}if(n instanceof ExpressionStmt&&((ExpressionStmt)n).getExpression() instanceof VariableDeclarationExpr)return expand(((ExpressionStmt)n).getExpression());if(n instanceof LocalClassDeclarationStmt)return Collections.singletonList(convert(((LocalClassDeclarationStmt)n).getClassDeclaration()));return Collections.singletonList(convert(n));}
    private Tree opt(Optional<? extends Node> n){return n.isPresent()?convert(n.get()):null;}
    private Tree variable(VariableDeclarator v,Node decl){return make(VariableTree.class,Kind.VARIABLE,decl,print(v.getType())+" "+print(v),"getModifiers",mods(decl,false),"getType",v.getType().isVarType()?null:convert(v.getType()),"getName",v.getNameAsString(),"getInitializer",opt(v.getInitializer()),"isVarArgs",false,"isRecordComponent",false);}
    private Tree param(Parameter p,boolean recordField){Tree type=p.getType().isUnknownType()||p.getType().isVarType()?null:convert(p.getType());if(p.isVarArgs())type=make(ArrayTypeTree.class,Kind.ARRAY_TYPE,p,type+"[]","getType",type);return node(VariableTree.class,Kind.VARIABLE,p,"getModifiers",mods(p,recordField),"getType",type,"getName",p.getNameAsString(),"getInitializer",null,"isVarArgs",p.isVarArgs(),"isRecordComponent",recordField);}
    private ExpressionStatementTree expressionStatement(Expression e){return make(ExpressionStatementTree.class,Kind.EXPRESSION_STATEMENT,e,print(e)+";","getExpression",convert(e));}
    private List<Tree> exprStatements(Iterable<? extends Expression> es){List<Tree> r=new ArrayList<>();for(Expression e:es)if(e instanceof VariableDeclarationExpr)r.addAll(expand(e));else r.add(expressionStatement(e));return r;}
    private Tree convert(Node n){if(n==null)return null;if(++depth>MAX_AST_DEPTH)throw new IllegalArgumentException("AST depth");try{return map(n);}finally{depth--;}}
    private Tree map(Node n){
        if(n instanceof CompilationUnit){CompilationUnit c=(CompilationUnit)n;return node(CompilationUnitTree.class,Kind.COMPILATION_UNIT,n,"getPackageName",c.getPackageDeclaration().map(p->name(p,p.getNameAsString())).orElse(null),"getImports",list(c.getImports()),"getTypeDecls",list(c.getTypes()),"module",opt(c.getModule()),"packageAnnotations",c.getPackageDeclaration().isPresent()?list(c.getPackageDeclaration().get().getAnnotations()):Collections.emptyList());}
        if(n instanceof ImportDeclaration){ImportDeclaration i=(ImportDeclaration)n;return node(ImportTree.class,Kind.IMPORT,n,"isStatic",i.isStatic(),"getQualifiedIdentifier",name(n,i.getNameAsString()+(i.isAsterisk()?".*":"")));}
        if(n instanceof TypeDeclaration){TypeDeclaration<?> c=(TypeDeclaration<?>)n;Kind kind=Kind.CLASS;Tree parent=null;List<Tree> interfaces=new ArrayList<>(),parameters=new ArrayList<>(),members=new ArrayList<>(),permits=Collections.emptyList();
            if(c instanceof ClassOrInterfaceDeclaration){ClassOrInterfaceDeclaration d=(ClassOrInterfaceDeclaration)c;kind=d.isInterface()?Kind.INTERFACE:Kind.CLASS;parameters=list(d.getTypeParameters());permits=list(d.getPermittedTypes());if(d.isInterface())interfaces.addAll(list(d.getExtendedTypes()));else if(!d.getExtendedTypes().isEmpty())parent=convert(d.getExtendedTypes().get(0));interfaces.addAll(list(d.getImplementedTypes()));}
            else if(c instanceof RecordDeclaration){RecordDeclaration d=(RecordDeclaration)c;kind=Kind.RECORD;parameters=list(d.getTypeParameters());interfaces=list(d.getImplementedTypes());for(Parameter p:d.getParameters())members.add(param(p,true));}
            else if(c instanceof EnumDeclaration){EnumDeclaration d=(EnumDeclaration)c;kind=Kind.ENUM;interfaces=list(d.getImplementedTypes());for(EnumConstantDeclaration e:d.getEntries())members.add(enumConstant(e,c.getNameAsString()));}
            else if(c instanceof AnnotationDeclaration)kind=Kind.ANNOTATION_TYPE;
            members.addAll(list(c.getMembers()));return node(ClassTree.class,kind,n,"getModifiers",mods(c,false),"getSimpleName",c.getNameAsString(),"getTypeParameters",parameters,"getExtendsClause",parent,"getImplementsClause",interfaces,"getPermitsClause",permits,"getMembers",members);}
        if(n instanceof CallableDeclaration){CallableDeclaration<?> c=(CallableDeclaration<?>)n;boolean method=c instanceof MethodDeclaration;Tree body=method?opt(((MethodDeclaration)c).getBody()):convert(((ConstructorDeclaration)c).getBody());return node(MethodTree.class,Kind.METHOD,n,"isCompactConstructor",false,"getModifiers",mods(c,false),"getName",method?c.getNameAsString():"<init>","getReturnType",method?convert(((MethodDeclaration)c).getType()):null,"getTypeParameters",list(c.getTypeParameters()),"getParameters",list(c.getParameters()),"getThrows",list(c.getThrownExceptions()),"getBody",body,"getDefaultValue",null);}
        if(n instanceof CompactConstructorDeclaration){CompactConstructorDeclaration c=(CompactConstructorDeclaration)n;List<Tree> parameters=new ArrayList<>();if(c.getParentNode().orElse(null) instanceof RecordDeclaration)for(Parameter p:((RecordDeclaration)c.getParentNode().get()).getParameters())parameters.add(param(p,false));return node(MethodTree.class,Kind.METHOD,n,"isCompactConstructor",true,"getModifiers",mods(c,false),"getName","<init>","getReturnType",null,"getTypeParameters",list(c.getTypeParameters()),"getParameters",parameters,"getThrows",list(c.getThrownExceptions()),"getBody",convert(c.getBody()),"getDefaultValue",null);}
        if(n instanceof AnnotationMemberDeclaration){AnnotationMemberDeclaration a=(AnnotationMemberDeclaration)n;return node(MethodTree.class,Kind.METHOD,n,"isCompactConstructor",false,"getModifiers",mods(a,false),"getName",a.getNameAsString(),"getReturnType",convert(a.getType()),"getTypeParameters",Collections.emptyList(),"getParameters",Collections.emptyList(),"getThrows",Collections.emptyList(),"getBody",null,"getDefaultValue",opt(a.getDefaultValue()));}
        if(n instanceof Parameter)return param((Parameter)n,false);
        if(n instanceof TypeParameter){TypeParameter p=(TypeParameter)n;return node(TypeParameterTree.class,Kind.TYPE_PARAMETER,n,"getName",p.getNameAsString(),"getBounds",list(p.getTypeBound()));}
        if(n instanceof InitializerDeclaration){InitializerDeclaration i=(InitializerDeclaration)n;return node(BlockTree.class,Kind.BLOCK,n,"getStatements",list(i.getBody().getStatements()),"isStatic",i.isStatic());}
        if(n instanceof BlockStmt)return node(BlockTree.class,Kind.BLOCK,n,"getStatements",list(((BlockStmt)n).getStatements()),"isStatic",false);
        if(n instanceof ExpressionStmt)return expressionStatement(((ExpressionStmt)n).getExpression());
        if(n instanceof ReturnStmt)return node(ReturnTree.class,Kind.RETURN,n,"getExpression",opt(((ReturnStmt)n).getExpression()));
        if(n instanceof ThrowStmt)return node(ThrowTree.class,Kind.THROW,n,"getExpression",convert(((ThrowStmt)n).getExpression()));
        if(n instanceof AssertStmt){AssertStmt s=(AssertStmt)n;return node(AssertTree.class,Kind.ASSERT,n,"getCondition",convert(s.getCheck()),"getDetail",opt(s.getMessage()));}
        if(n instanceof SynchronizedStmt){SynchronizedStmt s=(SynchronizedStmt)n;return node(SynchronizedTree.class,Kind.SYNCHRONIZED,n,"getExpression",convert(s.getExpression()),"getBlock",convert(s.getBody()));}
        if(n instanceof IfStmt){IfStmt s=(IfStmt)n;return node(IfTree.class,Kind.IF,n,"getCondition",paren(s.getCondition()),"getThenStatement",convert(s.getThenStmt()),"getElseStatement",opt(s.getElseStmt()));}
        if(n instanceof ForStmt){ForStmt s=(ForStmt)n;return node(ForLoopTree.class,Kind.FOR_LOOP,n,"getInitializer",exprStatements(s.getInitialization()),"getCondition",opt(s.getCompare()),"getUpdate",exprStatements(s.getUpdate()),"getStatement",convert(s.getBody()));}
        if(n instanceof ForEachStmt){ForEachStmt s=(ForEachStmt)n;return node(EnhancedForLoopTree.class,Kind.ENHANCED_FOR_LOOP,n,"getVariable",expand(s.getVariable()).get(0),"getExpression",convert(s.getIterable()),"getStatement",convert(s.getBody()));}
        if(n instanceof WhileStmt){WhileStmt s=(WhileStmt)n;return node(WhileLoopTree.class,Kind.WHILE_LOOP,n,"getCondition",paren(s.getCondition()),"getStatement",convert(s.getBody()));}
        if(n instanceof DoStmt){DoStmt s=(DoStmt)n;return node(DoWhileLoopTree.class,Kind.DO_WHILE_LOOP,n,"getStatement",convert(s.getBody()),"getCondition",paren(s.getCondition()));}
        if(n instanceof LabeledStmt){LabeledStmt s=(LabeledStmt)n;return node(LabeledStatementTree.class,Kind.LABELED_STATEMENT,n,"getLabel",s.getLabel().asString(),"getStatement",convert(s.getStatement()));}
        if(n instanceof BreakStmt)return node(BreakTree.class,Kind.BREAK,n,"getLabel",((BreakStmt)n).getLabel().map(SimpleName::asString).orElse(null));
        if(n instanceof ContinueStmt)return node(ContinueTree.class,Kind.CONTINUE,n,"getLabel",((ContinueStmt)n).getLabel().map(SimpleName::asString).orElse(null));
        if(n instanceof TryStmt){TryStmt s=(TryStmt)n;return node(TryTree.class,Kind.TRY,n,"getResources",exprStatements(s.getResources()),"getBlock",convert(s.getTryBlock()),"getCatches",list(s.getCatchClauses()),"getFinallyBlock",opt(s.getFinallyBlock()));}
        if(n instanceof CatchClause){CatchClause s=(CatchClause)n;return node(CatchTree.class,Kind.CATCH,n,"getParameter",convert(s.getParameter()),"getBlock",convert(s.getBody()));}
        if(n instanceof SwitchStmt){SwitchStmt s=(SwitchStmt)n;return node(SwitchTree.class,Kind.SWITCH,n,"getExpression",paren(s.getSelector()),"getCases",list(s.getEntries()));}
        if(n instanceof SwitchExpr){SwitchExpr s=(SwitchExpr)n;return node(SwitchExpressionTree.class,Kind.SWITCH_EXPRESSION,n,"getExpression",paren(s.getSelector()),"getCases",list(s.getEntries()));}
        if(n instanceof SwitchEntry){SwitchEntry s=(SwitchEntry)n;List<Tree> labels=list(s.getLabels());boolean group=s.getType()==SwitchEntry.Type.STATEMENT_GROUP;List<Tree> statements=list(s.getStatements());Tree body=group||statements.size()!=1?null:statements.get(0);if(body instanceof ExpressionStatementTree&&s.getParentNode().orElse(null) instanceof SwitchExpr)body=((ExpressionStatementTree)body).getExpression();return node(CaseTree.class,Kind.CASE,n,"isDefault",s.isDefault()||labels.isEmpty(),"getExpressions",labels,"getExpression",labels.isEmpty()?null:labels.get(0),"getGuard",opt(s.getGuard()),"getStatements",group?statements:null,"getBody",body);}
        if(n instanceof YieldStmt)return node(YieldTree.class,Kind.YIELD,n,"getValue",convert(((YieldStmt)n).getExpression()));
        if(n instanceof NameExpr)return id(n,((NameExpr)n).getNameAsString());
        if(n instanceof ThisExpr||n instanceof SuperExpr)return name(n,print(n));
        if(n instanceof FieldAccessExpr){FieldAccessExpr f=(FieldAccessExpr)n;return node(MemberSelectTree.class,Kind.MEMBER_SELECT,n,"getExpression",convert(f.getScope()),"getIdentifier",f.getNameAsString());}
        if(n instanceof ClassExpr)return node(MemberSelectTree.class,Kind.MEMBER_SELECT,n,"getExpression",convert(((ClassExpr)n).getType()),"getIdentifier","class");
        if(n instanceof MethodCallExpr){MethodCallExpr m=(MethodCallExpr)n;Tree select=m.getScope().isPresent()?make(MemberSelectTree.class,Kind.MEMBER_SELECT,n,print(m.getScope().get())+"."+m.getNameAsString(),"getExpression",convert(m.getScope().get()),"getIdentifier",m.getNameAsString()):id(n,m.getNameAsString());return node(MethodInvocationTree.class,Kind.METHOD_INVOCATION,n,"getTypeArguments",m.getTypeArguments().map(this::list).orElse(Collections.emptyList()),"getMethodSelect",select,"getArguments",list(m.getArguments()));}
        if(n instanceof ExplicitConstructorInvocationStmt){ExplicitConstructorInvocationStmt m=(ExplicitConstructorInvocationStmt)n;Tree call=node(MethodInvocationTree.class,Kind.METHOD_INVOCATION,n,"getTypeArguments",m.getTypeArguments().map(this::list).orElse(Collections.emptyList()),"getMethodSelect",m.getExpression().isPresent()?make(MemberSelectTree.class,Kind.MEMBER_SELECT,n,print(m.getExpression().get())+".super","getExpression",convert(m.getExpression().get()),"getIdentifier","super"):id(n,m.isThis()?"this":"super"),"getArguments",list(m.getArguments()));return node(ExpressionStatementTree.class,Kind.EXPRESSION_STATEMENT,n,"getExpression",call);}
        if(n instanceof MethodReferenceExpr){MethodReferenceExpr r=(MethodReferenceExpr)n;return node(MemberReferenceTree.class,Kind.MEMBER_REFERENCE,n,"getQualifierExpression",convert(r.getScope()),"getName",r.getIdentifier(),"getTypeArguments",r.getTypeArguments().map(this::list).orElse(Collections.emptyList()));}
        if(n instanceof LiteralExpr){Object val;Kind k; if(n instanceof StringLiteralExpr){val=((StringLiteralExpr)n).asString();k=Kind.STRING_LITERAL;}else if(n instanceof TextBlockLiteralExpr){String token=n.getTokenRange().map(r->r.getBegin().getText()).orElse("");if(!token.matches("(?s)\"\"\"[ \t\f]*(?:\r\n|\r|\n).*"))throw new IllegalArgumentException("invalid text block opening");val=((TextBlockLiteralExpr)n).asString();k=Kind.STRING_LITERAL;}else if(n instanceof IntegerLiteralExpr){val=((IntegerLiteralExpr)n).asNumber().intValue();k=Kind.INT_LITERAL;}else if(n instanceof LongLiteralExpr){val=((LongLiteralExpr)n).asNumber().longValue();k=Kind.LONG_LITERAL;}else if(n instanceof DoubleLiteralExpr){String raw=((DoubleLiteralExpr)n).getValue();boolean fl=raw.endsWith("f")||raw.endsWith("F");val=fl?(Object)Float.valueOf(raw.replace("_","")):Double.valueOf(raw.replace("_",""));k=fl?Kind.FLOAT_LITERAL:Kind.DOUBLE_LITERAL;}else if(n instanceof CharLiteralExpr){val=((CharLiteralExpr)n).asChar();k=Kind.CHAR_LITERAL;}else if(n instanceof BooleanLiteralExpr){val=((BooleanLiteralExpr)n).getValue();k=Kind.BOOLEAN_LITERAL;}else {val=null;k=Kind.NULL_LITERAL;}return node(LiteralTree.class,k,n,"getValue",val);}
        if(n instanceof AnnotationExpr){AnnotationExpr a=(AnnotationExpr)n;List<Tree> args=new ArrayList<>();if(a instanceof SingleMemberAnnotationExpr)args.add(convert(((SingleMemberAnnotationExpr)a).getMemberValue()));else if(a instanceof NormalAnnotationExpr)for(MemberValuePair p:((NormalAnnotationExpr)a).getPairs())args.add(node(AssignmentTree.class,Kind.ASSIGNMENT,p,"getVariable",id(p,p.getNameAsString()),"getExpression",convert(p.getValue())));return node(AnnotationTree.class,Kind.ANNOTATION,n,"getAnnotationType",name(a,a.getNameAsString()),"getArguments",args);}
        if(n instanceof ObjectCreationExpr){ObjectCreationExpr c=(ObjectCreationExpr)n;Tree body=c.getAnonymousClassBody().isPresent()?make(ClassTree.class,Kind.CLASS,n,"","getModifiers",mods(n,false),"getSimpleName","","getTypeParameters",Collections.emptyList(),"getExtendsClause",null,"getImplementsClause",Collections.emptyList(),"getPermitsClause",Collections.emptyList(),"getMembers",list(c.getAnonymousClassBody().get())):null;return node(NewClassTree.class,Kind.NEW_CLASS,n,"getEnclosingExpression",opt(c.getScope()),"getTypeArguments",c.getTypeArguments().map(this::list).orElse(Collections.emptyList()),"getIdentifier",convert(c.getType()),"getArguments",list(c.getArguments()),"getClassBody",body);}
        if(n instanceof ArrayCreationExpr){ArrayCreationExpr a=(ArrayCreationExpr)n;List<Tree> dimensions=new ArrayList<>();Tree type=convert(a.getElementType());for(ArrayCreationLevel level:a.getLevels())if(level.getDimension().isPresent())dimensions.add(convert(level.getDimension().get()));else if(!a.getInitializer().isPresent()||level!=a.getLevels().get(0))type=make(ArrayTypeTree.class,Kind.ARRAY_TYPE,level,type+"[]","getType",type);return node(NewArrayTree.class,Kind.NEW_ARRAY,n,"getType",type,"getDimensions",dimensions,"getInitializers",a.getInitializer().map(x->list(x.getValues())).orElse(null));}
        if(n instanceof ArrayInitializerExpr)return node(NewArrayTree.class,Kind.NEW_ARRAY,n,"getType",null,"getDimensions",Collections.emptyList(),"getInitializers",list(((ArrayInitializerExpr)n).getValues()));
        if(n instanceof ArrayAccessExpr){ArrayAccessExpr a=(ArrayAccessExpr)n;return node(ArrayAccessTree.class,Kind.ARRAY_ACCESS,n,"getExpression",convert(a.getName()),"getIndex",convert(a.getIndex()));}
        if(n instanceof AssignExpr){AssignExpr a=(AssignExpr)n;String op=a.getOperator().name();if(op.equals("ASSIGN"))return node(AssignmentTree.class,Kind.ASSIGNMENT,n,"getVariable",convert(a.getTarget()),"getExpression",convert(a.getValue()));switch(op){case "BINARY_AND":op="AND";break;case "BINARY_OR":op="OR";break;case "SIGNED_RIGHT_SHIFT":op="RIGHT_SHIFT";break;}return node(CompoundAssignmentTree.class,kind(op+"_ASSIGNMENT"),n,"getVariable",convert(a.getTarget()),"getExpression",convert(a.getValue()));}
        if(n instanceof InstanceOfExpr){InstanceOfExpr e=(InstanceOfExpr)n;return node(InstanceOfTree.class,Kind.INSTANCE_OF,n,"getExpression",convert(e.getExpression()),"getType",convert(e.getType()),"getPattern",opt(e.getPattern()));}
        if(n instanceof RecordPatternExpr){RecordPatternExpr e=(RecordPatternExpr)n;return node(RecordPatternTree.class,Kind.RECORD_PATTERN,n,"getType",convert(e.getType()),"getPatterns",list(e.getPatternList()));}
        if(n instanceof TypePatternExpr){TypePatternExpr e=(TypePatternExpr)n;return node(TypePatternTree.class,Kind.TYPE_PATTERN,n,"getType",convert(e.getType()),"getName",e.getNameAsString());}
        if(n instanceof BinaryExpr){BinaryExpr b=(BinaryExpr)n;String op=b.getOperator().name();switch(op){case "OR":op="CONDITIONAL_OR";break;case "AND":op="CONDITIONAL_AND";break;case "BINARY_OR":op="OR";break;case "BINARY_AND":op="AND";break;case "XOR":break;case "EQUALS":op="EQUAL_TO";break;case "NOT_EQUALS":op="NOT_EQUAL_TO";break;case "LESS":op="LESS_THAN";break;case "GREATER":op="GREATER_THAN";break;case "LESS_EQUALS":op="LESS_THAN_EQUAL";break;case "GREATER_EQUALS":op="GREATER_THAN_EQUAL";break;case "SIGNED_RIGHT_SHIFT":op="RIGHT_SHIFT";break;}return node(BinaryTree.class,kind(op),n,"getLeftOperand",convert(b.getLeft()),"getRightOperand",convert(b.getRight()));}
        if(n instanceof UnaryExpr){UnaryExpr u=(UnaryExpr)n;String op=u.getOperator().name();if(op.equals("PLUS")||op.equals("MINUS"))op="UNARY_"+op;return node(UnaryTree.class,kind(op),n,"getExpression",convert(u.getExpression()));}
        if(n instanceof EnclosedExpr)return node(ParenthesizedTree.class,Kind.PARENTHESIZED,n,"getExpression",convert(((EnclosedExpr)n).getInner()));
        if(n instanceof CastExpr){CastExpr c=(CastExpr)n;return node(TypeCastTree.class,Kind.TYPE_CAST,n,"getType",convert(c.getType()),"getExpression",convert(c.getExpression()));}
        if(n instanceof ConditionalExpr){ConditionalExpr c=(ConditionalExpr)n;return node(ConditionalExpressionTree.class,Kind.CONDITIONAL_EXPRESSION,n,"getCondition",convert(c.getCondition()),"getTrueExpression",convert(c.getThenExpr()),"getFalseExpression",convert(c.getElseExpr()));}
        if(n instanceof LambdaExpr){LambdaExpr l=(LambdaExpr)n;Tree body=convert(l.getBody());if(body instanceof ExpressionStatementTree)body=((ExpressionStatementTree)body).getExpression();return node(LambdaExpressionTree.class,Kind.LAMBDA_EXPRESSION,n,"getParameters",list(l.getParameters()),"getBody",body);}
        if(n instanceof TypeExpr)return convert(((TypeExpr)n).getType());
        if(n instanceof ClassOrInterfaceType){ClassOrInterfaceType t=(ClassOrInterfaceType)n;ExpressionTree base=t.getScope().isPresent()?make(MemberSelectTree.class,Kind.MEMBER_SELECT,n,print(t.getScope().get())+"."+t.getNameAsString(),"getExpression",convert(t.getScope().get()),"getIdentifier",t.getNameAsString()):id(n,t.getNameAsString());return t.getTypeArguments().isPresent()?node(ParameterizedTypeTree.class,Kind.PARAMETERIZED_TYPE,n,"getType",base,"getTypeArguments",list(t.getTypeArguments().get())):base;}
        if(n instanceof ArrayType)return node(ArrayTypeTree.class,Kind.ARRAY_TYPE,n,"getType",convert(((ArrayType)n).getComponentType()));
        if(n instanceof PrimitiveType||n instanceof VoidType)return node(ExpressionTree.class,Kind.PRIMITIVE_TYPE,n);
        if(n instanceof VarType)return id(n,"var");
        if(n instanceof WildcardType){WildcardType w=(WildcardType)n;return node(WildcardTree.class,w.getExtendedType().isPresent()?Kind.EXTENDS_WILDCARD:w.getSuperType().isPresent()?Kind.SUPER_WILDCARD:Kind.UNBOUNDED_WILDCARD,n,"getBound",w.getExtendedType().isPresent()?opt(w.getExtendedType()):opt(w.getSuperType()));}
        if(n instanceof UnionType)return node(UnionTypeTree.class,Kind.UNION_TYPE,n,"getTypeAlternatives",list(((UnionType)n).getElements()));
        if(n instanceof EmptyStmt)return node(StatementTree.class,Kind.EMPTY_STATEMENT,n);
        return unknown(n,n instanceof Statement?StatementTree.class:n instanceof Expression||n instanceof Type?ExpressionTree.class:Tree.class);
    }
    private Tree enumConstant(EnumConstantDeclaration e,String type){Tree body=e.getClassBody().isEmpty()?null:make(ClassTree.class,Kind.CLASS,e,"","getModifiers",mods(e,false),"getSimpleName","","getTypeParameters",Collections.emptyList(),"getExtendsClause",null,"getImplementsClause",Collections.emptyList(),"getPermitsClause",Collections.emptyList(),"getMembers",list(e.getClassBody()));Tree creation=make(NewClassTree.class,Kind.NEW_CLASS,e,"new "+type+"()","getEnclosingExpression",null,"getTypeArguments",Collections.emptyList(),"getIdentifier",id(e,type),"getArguments",list(e.getArguments()),"getClassBody",body);return node(VariableTree.class,Kind.VARIABLE,e,"getModifiers",mods(e,false),"getType",id(e,type),"getName",e.getNameAsString(),"getInitializer",creation,"isVarArgs",false,"isRecordComponent",false);}
    private Tree paren(Expression e){return make(ParenthesizedTree.class,Kind.PARENTHESIZED,e,"("+print(e)+")","getExpression",convert(e));}
    private Tree unknown(Node n,Class<? extends Tree> api){return node(api,Kind.OTHER,n,"unhandled",list(n.getChildNodes()));}
    private static Kind kind(String s){try{return Kind.valueOf(s);}catch(IllegalArgumentException e){return Kind.OTHER;}}
}

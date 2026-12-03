package io.javaapplicationanalyzer.analysis.syntax;
import java.util.*;
/** Internal syntax boundary: no dependency on a JDK compiler AST. */
public final class Syntax {
    private Syntax() {}
    public enum Modifier { PUBLIC, PROTECTED, PRIVATE, ABSTRACT, DEFAULT, STATIC, FINAL, TRANSIENT, VOLATILE, SYNCHRONIZED, NATIVE, STRICTFP, SEALED, NON_SEALED }
    public interface Tree {
        enum Kind { COMPILATION_UNIT, IMPORT, CLASS, INTERFACE, ANNOTATION_TYPE, ENUM, RECORD, MODIFIERS, METHOD, TYPE_PARAMETER, VARIABLE, BLOCK, EXPRESSION_STATEMENT, RETURN, THROW, ASSERT, IF, SYNCHRONIZED, FOR_LOOP, ENHANCED_FOR_LOOP, WHILE_LOOP, DO_WHILE_LOOP, BREAK, CONTINUE, LABELED_STATEMENT, TRY, CATCH, SWITCH, SWITCH_EXPRESSION, CASE, YIELD, IDENTIFIER, MEMBER_SELECT, METHOD_INVOCATION, MEMBER_REFERENCE, STRING_LITERAL, INT_LITERAL, LONG_LITERAL, FLOAT_LITERAL, DOUBLE_LITERAL, BOOLEAN_LITERAL, CHAR_LITERAL, NULL_LITERAL, ANNOTATION, NEW_CLASS, NEW_ARRAY, ARRAY_ACCESS, ARRAY_TYPE, PARAMETERIZED_TYPE, ANNOTATED_TYPE, UNBOUNDED_WILDCARD, EXTENDS_WILDCARD, SUPER_WILDCARD, UNION_TYPE, ASSIGNMENT, PLUS_ASSIGNMENT, MINUS_ASSIGNMENT, MULTIPLY_ASSIGNMENT, DIVIDE_ASSIGNMENT, REMAINDER_ASSIGNMENT, AND_ASSIGNMENT, OR_ASSIGNMENT, XOR_ASSIGNMENT, LEFT_SHIFT_ASSIGNMENT, RIGHT_SHIFT_ASSIGNMENT, UNSIGNED_RIGHT_SHIFT_ASSIGNMENT, PLUS, MINUS, MULTIPLY, DIVIDE, REMAINDER, EQUAL_TO, NOT_EQUAL_TO, LESS_THAN, LESS_THAN_EQUAL, GREATER_THAN, GREATER_THAN_EQUAL, CONDITIONAL_AND, CONDITIONAL_OR, AND, OR, XOR, LEFT_SHIFT, RIGHT_SHIFT, UNSIGNED_RIGHT_SHIFT, PREFIX_INCREMENT, PREFIX_DECREMENT, POSTFIX_INCREMENT, POSTFIX_DECREMENT, UNARY_PLUS, UNARY_MINUS, LOGICAL_COMPLEMENT, BITWISE_COMPLEMENT, PARENTHESIZED, TYPE_CAST, CONDITIONAL_EXPRESSION, LAMBDA_EXPRESSION, PRIMITIVE_TYPE, EMPTY_STATEMENT, INSTANCE_OF, TYPE_PATTERN, RECORD_PATTERN, OTHER }
        Kind getKind();
        List<Tree> children();
        long offset();
        long line();
        String doc();
    }
    public interface ExpressionTree extends Tree {  }
    public interface StatementTree extends Tree {  }
    public interface CompilationUnitTree extends Tree { ExpressionTree getPackageName(); List<ImportTree> getImports(); List<Tree> getTypeDecls(); }
    public interface ImportTree extends Tree { boolean isStatic(); Tree getQualifiedIdentifier(); }
    public interface ClassTree extends StatementTree { ModifiersTree getModifiers(); String getSimpleName(); List<TypeParameterTree> getTypeParameters(); Tree getExtendsClause(); List<Tree> getImplementsClause(); List<Tree> getPermitsClause(); List<Tree> getMembers(); }
    public interface ModifiersTree extends Tree { Set<Modifier> getFlags(); List<AnnotationTree> getAnnotations(); }
    public interface MethodTree extends Tree { boolean isCompactConstructor(); ModifiersTree getModifiers(); String getName(); Tree getReturnType(); List<TypeParameterTree> getTypeParameters(); List<VariableTree> getParameters(); List<ExpressionTree> getThrows(); BlockTree getBody(); Tree getDefaultValue(); }
    public interface TypeParameterTree extends Tree { String getName(); List<Tree> getBounds(); }
    public interface VariableTree extends StatementTree { ModifiersTree getModifiers(); String getName(); Tree getType(); ExpressionTree getInitializer(); boolean isVarArgs(); boolean isRecordComponent(); }
    public interface BlockTree extends StatementTree { List<StatementTree> getStatements(); boolean isStatic(); }
    public interface ExpressionStatementTree extends StatementTree { ExpressionTree getExpression(); }
    public interface ReturnTree extends StatementTree { ExpressionTree getExpression(); }
    public interface ThrowTree extends StatementTree { ExpressionTree getExpression(); }
    public interface AssertTree extends StatementTree { ExpressionTree getCondition(); ExpressionTree getDetail(); }
    public interface IfTree extends StatementTree { ExpressionTree getCondition(); StatementTree getThenStatement(); StatementTree getElseStatement(); }
    public interface SynchronizedTree extends StatementTree { ExpressionTree getExpression(); BlockTree getBlock(); }
    public interface ForLoopTree extends StatementTree { List<StatementTree> getInitializer(); ExpressionTree getCondition(); List<ExpressionStatementTree> getUpdate(); StatementTree getStatement(); }
    public interface EnhancedForLoopTree extends StatementTree { VariableTree getVariable(); ExpressionTree getExpression(); StatementTree getStatement(); }
    public interface WhileLoopTree extends StatementTree { ExpressionTree getCondition(); StatementTree getStatement(); }
    public interface DoWhileLoopTree extends StatementTree { StatementTree getStatement(); ExpressionTree getCondition(); }
    public interface LabeledStatementTree extends StatementTree { String getLabel(); StatementTree getStatement(); }
    public interface BreakTree extends StatementTree { String getLabel(); }
    public interface ContinueTree extends StatementTree { String getLabel(); }
    public interface TryTree extends StatementTree { List<Tree> getResources(); BlockTree getBlock(); List<CatchTree> getCatches(); BlockTree getFinallyBlock(); }
    public interface CatchTree extends Tree { VariableTree getParameter(); BlockTree getBlock(); }
    public interface SwitchTree extends StatementTree { ExpressionTree getExpression(); List<CaseTree> getCases(); }
    public interface SwitchExpressionTree extends ExpressionTree { ExpressionTree getExpression(); List<CaseTree> getCases(); }
    public interface CaseTree extends Tree { boolean isDefault(); List<ExpressionTree> getExpressions(); ExpressionTree getExpression(); ExpressionTree getGuard(); List<StatementTree> getStatements(); Tree getBody(); }
    public interface YieldTree extends StatementTree { ExpressionTree getValue(); }
    public interface IdentifierTree extends ExpressionTree { String getName(); }
    public interface MemberSelectTree extends ExpressionTree { ExpressionTree getExpression(); String getIdentifier(); }
    public interface MethodInvocationTree extends ExpressionTree { List<Tree> getTypeArguments(); ExpressionTree getMethodSelect(); List<ExpressionTree> getArguments(); }
    public interface MemberReferenceTree extends ExpressionTree { ExpressionTree getQualifierExpression(); String getName(); List<ExpressionTree> getTypeArguments(); }
    public interface LiteralTree extends ExpressionTree { Object getValue(); }
    public interface AnnotationTree extends ExpressionTree { Tree getAnnotationType(); List<ExpressionTree> getArguments(); }
    public interface NewClassTree extends ExpressionTree { ExpressionTree getEnclosingExpression(); List<Tree> getTypeArguments(); ExpressionTree getIdentifier(); List<ExpressionTree> getArguments(); ClassTree getClassBody(); }
    public interface NewArrayTree extends ExpressionTree { Tree getType(); List<ExpressionTree> getDimensions(); List<ExpressionTree> getInitializers(); }
    public interface ArrayAccessTree extends ExpressionTree { ExpressionTree getExpression(); ExpressionTree getIndex(); }
    public interface ArrayTypeTree extends ExpressionTree { Tree getType(); }
    public interface ParameterizedTypeTree extends ExpressionTree { Tree getType(); List<Tree> getTypeArguments(); }
    public interface AnnotatedTypeTree extends ExpressionTree { ExpressionTree getUnderlyingType(); List<AnnotationTree> getAnnotations(); }
    public interface WildcardTree extends Tree { Tree getBound(); }
    public interface UnionTypeTree extends Tree { List<Tree> getTypeAlternatives(); }
    public interface AssignmentTree extends ExpressionTree { ExpressionTree getVariable(); ExpressionTree getExpression(); }
    public interface CompoundAssignmentTree extends ExpressionTree { ExpressionTree getVariable(); ExpressionTree getExpression(); }
    public interface BinaryTree extends ExpressionTree { ExpressionTree getLeftOperand(); ExpressionTree getRightOperand(); }
    public interface UnaryTree extends ExpressionTree { ExpressionTree getExpression(); }
    public interface InstanceOfTree extends ExpressionTree { ExpressionTree getExpression(); Tree getType(); Tree getPattern(); }
    public interface RecordPatternTree extends ExpressionTree { Tree getType(); List<Tree> getPatterns(); }
    public interface TypePatternTree extends ExpressionTree { Tree getType(); String getName(); }
    public interface ParenthesizedTree extends ExpressionTree { ExpressionTree getExpression(); }
    public interface TypeCastTree extends ExpressionTree { Tree getType(); ExpressionTree getExpression(); }
    public interface ConditionalExpressionTree extends ExpressionTree { ExpressionTree getCondition(); ExpressionTree getTrueExpression(); ExpressionTree getFalseExpression(); }
    public interface LambdaExpressionTree extends ExpressionTree { List<VariableTree> getParameters(); Tree getBody(); }
    public static class TreeScanner<R,P> {
        public R scan(Tree t,P p) {
            if(t==null)return null;
            if(t instanceof AssignmentTree)return visitAssignment((AssignmentTree)t,p);
            if(t instanceof ClassTree)return visitClass((ClassTree)t,p);
            if(t instanceof MethodTree)return visitMethod((MethodTree)t,p);
            if(t instanceof CompoundAssignmentTree)return visitCompoundAssignment((CompoundAssignmentTree)t,p);
            if(t instanceof ConditionalExpressionTree)return visitConditionalExpression((ConditionalExpressionTree)t,p);
            if(t instanceof DoWhileLoopTree)return visitDoWhileLoop((DoWhileLoopTree)t,p);
            if(t instanceof IdentifierTree)return visitIdentifier((IdentifierTree)t,p);
            if(t instanceof IfTree)return visitIf((IfTree)t,p);
            if(t instanceof LambdaExpressionTree)return visitLambdaExpression((LambdaExpressionTree)t,p);
            if(t instanceof MethodInvocationTree)return visitMethodInvocation((MethodInvocationTree)t,p);
            if(t instanceof NewClassTree)return visitNewClass((NewClassTree)t,p);
            if(t instanceof ReturnTree)return visitReturn((ReturnTree)t,p);
            if(t instanceof ThrowTree)return visitThrow((ThrowTree)t,p);
            if(t instanceof UnaryTree)return visitUnary((UnaryTree)t,p);
            if(t instanceof VariableTree)return visitVariable((VariableTree)t,p);
            if(t instanceof WhileLoopTree)return visitWhileLoop((WhileLoopTree)t,p);
            return children(t,p);
        }
        public R scan(Iterable<? extends Tree> ts,P p){if(ts!=null)for(Tree t:ts)scan(t,p);return null;}
        private R children(Tree t,P p){return scan(t.children(),p);}
        public R visitAssignment(AssignmentTree t,P p){return children(t,p);}
        public R visitClass(ClassTree t,P p){return children(t,p);}
        public R visitMethod(MethodTree t,P p){return children(t,p);}
        public R visitCompoundAssignment(CompoundAssignmentTree t,P p){return children(t,p);}
        public R visitConditionalExpression(ConditionalExpressionTree t,P p){return children(t,p);}
        public R visitDoWhileLoop(DoWhileLoopTree t,P p){return children(t,p);}
        public R visitIdentifier(IdentifierTree t,P p){return children(t,p);}
        public R visitIf(IfTree t,P p){return children(t,p);}
        public R visitLambdaExpression(LambdaExpressionTree t,P p){return children(t,p);}
        public R visitMethodInvocation(MethodInvocationTree t,P p){return children(t,p);}
        public R visitNewClass(NewClassTree t,P p){return children(t,p);}
        public R visitReturn(ReturnTree t,P p){return children(t,p);}
        public R visitThrow(ThrowTree t,P p){return children(t,p);}
        public R visitUnary(UnaryTree t,P p){return children(t,p);}
        public R visitVariable(VariableTree t,P p){return children(t,p);}
        public R visitWhileLoop(WhileLoopTree t,P p){return children(t,p);}
    }
}

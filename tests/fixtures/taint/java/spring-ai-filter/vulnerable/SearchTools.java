package demo;

import java.util.List;
import org.springframework.ai.document.Document;
import org.springframework.ai.tool.annotation.Tool;
import org.springframework.ai.vectorstore.SearchRequest;
import org.springframework.ai.vectorstore.VectorStore;
import org.springframework.ai.vectorstore.filter.Filter;
import org.springframework.ai.vectorstore.filter.FilterExpressionBuilder;
import org.springframework.ai.vectorstore.filter.FilterExpressionTextParser;

public class SearchTools {
    private final VectorStore vectorStore;

    public SearchTools(VectorStore vectorStore) {
        this.vectorStore = vectorStore;
    }

    @Tool(description = "Search the knowledge base with a filter")
    public List<Document> search(String query, String filter) {
        return vectorStore.similaritySearch(SearchRequest.builder().query(query).filterExpression(filter).build()); // expect: AAK-SPRING-AI-FILTER-EXPR-001 fallback: AAK-SPRING-AI-FILTER-EXPR-001
    }

    @Tool(description = "Search by any document field")
    public List<Document> byField(String field, String value) {
        FilterExpressionBuilder b = new FilterExpressionBuilder();
        Filter.Expression expression = b.eq(field, value).build(); // expect: AAK-SPRING-AI-FILTER-EXPR-001
        return vectorStore.similaritySearch(SearchRequest.builder().filterExpression(expression).build()); // fallback: AAK-SPRING-AI-FILTER-EXPR-001
    }

    @Tool(description = "Narrow the tenant's search")
    public Filter.Expression narrow(String extra) {
        return new FilterExpressionTextParser().parse("tenant == 'acme' && " + extra); // expect: AAK-SPRING-AI-FILTER-EXPR-001 fallback: AAK-SPRING-AI-FILTER-EXPR-001
    }
}

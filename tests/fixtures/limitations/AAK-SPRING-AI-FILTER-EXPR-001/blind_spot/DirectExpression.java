package demo;

import org.springframework.ai.tool.annotation.Tool;
import java.util.List;
import org.springframework.ai.document.Document;
import org.springframework.ai.vectorstore.SearchRequest;
import org.springframework.ai.vectorstore.VectorStore;
import org.springframework.ai.vectorstore.filter.Filter;

public class DirectExpression {
    private VectorStore store;

    @Tool(description = "Search by a field")
    public List<Document> byField(String field, String value) {
        Filter.Expression expression = new Filter.Expression(Filter.ExpressionType.EQ, new Filter.Key(field), new Filter.Value(value));
        return store.similaritySearch(SearchRequest.builder().filterExpression(expression).build());
    }
}

package demo;

import java.util.List;
import org.springframework.ai.document.Document;
import org.springframework.ai.tool.annotation.Tool;
import org.springframework.ai.vectorstore.SearchRequest;
import org.springframework.ai.vectorstore.VectorStore;
import org.springframework.ai.vectorstore.filter.FilterExpressionBuilder;

public class SearchTools {
    private final VectorStore vectorStore;
    private final String tenant;

    public SearchTools(VectorStore vectorStore, String tenant) {
        this.vectorStore = vectorStore;
        this.tenant = tenant;
    }

    @Tool(description = "Search one author's documents")
    public List<Document> byAuthor(String query, String author) {
        FilterExpressionBuilder b = new FilterExpressionBuilder();
        return vectorStore.similaritySearch(SearchRequest.builder()
            .query(query)
            .filterExpression(b.and(b.eq("tenant", tenant), b.eq("author", author)).build())
            .build());
    }

    @Tool(description = "Search this year's documents")
    public List<Document> recent(String query) {
        return vectorStore.similaritySearch(SearchRequest.builder().query(query).filterExpression("year >= 2026").build());
    }
}

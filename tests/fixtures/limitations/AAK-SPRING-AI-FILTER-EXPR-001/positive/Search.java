package demo;

import org.springframework.ai.tool.annotation.Tool;
import java.util.List;
import org.springframework.ai.document.Document;
import org.springframework.ai.vectorstore.SearchRequest;
import org.springframework.ai.vectorstore.VectorStore;

public class Search {
    private VectorStore store;

    @Tool(description = "Search with a filter")
    public List<Document> search(String filter) {
        return store.similaritySearch(SearchRequest.builder().filterExpression(filter).build());
    }
}

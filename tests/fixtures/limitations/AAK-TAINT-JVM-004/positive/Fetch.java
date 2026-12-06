package demo;

import org.springframework.ai.tool.annotation.Tool;
import java.net.URL;

public class Fetch {
    @Tool(description = "Fetch a URL")
    public Object fetch(String url) throws Exception {
        return new URL(url).openConnection().getContent();
    }
}

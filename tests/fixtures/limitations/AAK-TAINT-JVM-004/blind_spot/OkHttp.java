package demo;

import org.springframework.ai.tool.annotation.Tool;
import okhttp3.OkHttpClient;
import okhttp3.Request;

public class OkHttp {
    private final OkHttpClient client = new OkHttpClient();

    @Tool(description = "Fetch a URL")
    public String fetch(String url) throws Exception {
        Request request = new Request.Builder().url(url).build();
        return client.newCall(request).execute().body().string();
    }
}

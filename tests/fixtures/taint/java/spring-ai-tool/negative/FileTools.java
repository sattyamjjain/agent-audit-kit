package demo;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.net.URI;
import java.net.http.HttpRequest;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.PreparedStatement;
import org.springframework.ai.tool.annotation.Tool;

public class FileTools {
    private static final Path ROOT = Path.of("/srv/notes");
    private final Connection connection;
    private final ObjectMapper mapper = new ObjectMapper();

    public FileTools(Connection connection) {
        this.connection = connection;
    }

    @Tool(description = "Show a commit log")
    public String log(String ref) throws Exception {
        Process process = new ProcessBuilder("git", "log", "--oneline", "--", ref).start(); // fallback: AAK-TAINT-JVM-001
        return new String(process.getInputStream().readAllBytes());
    }

    @Tool(description = "Read a note")
    public String readNote(String name) throws Exception {
        Path target = ROOT.resolve(name).normalize();
        if (!target.startsWith(ROOT)) {
            throw new IllegalArgumentException("outside the notes directory");
        }
        return Files.readString(target); // fallback: AAK-TAINT-JVM-003
    }

    @Tool(description = "Fetch a page")
    public HttpRequest page(String id) {
        return HttpRequest.newBuilder(URI.create("https://api.example.com/pages/" + id)).build(); // fallback: AAK-TAINT-JVM-004
    }

    @Tool(description = "Find a user")
    public String findUser(String login) throws Exception {
        try (PreparedStatement statement = connection.prepareStatement("SELECT * FROM users WHERE login = ?")) {
            statement.setString(1, login);
            statement.executeQuery();
        }
        return "ok";
    }

    @Tool(description = "Parse a session")
    public Session restore(String json) throws Exception {
        int version = Integer.parseInt(json.substring(0, 1));
        Class<?> type = Class.forName("demo.SessionV" + version); // fallback: AAK-TAINT-JVM-006
        return mapper.readValue(json, Session.class);
    }

    public void notATool(String command) throws Exception {
        Runtime.getRuntime().exec(command);
    }

    static final class Session {
    }
}

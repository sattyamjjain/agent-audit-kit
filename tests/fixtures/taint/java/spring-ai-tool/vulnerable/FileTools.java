package demo;

import java.io.ByteArrayInputStream;
import java.io.ObjectInputStream;
import java.net.URL;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.sql.Connection;
import java.sql.Statement;
import java.util.Base64;
import org.springframework.ai.chat.model.ToolContext;
import org.springframework.ai.tool.annotation.Tool;
import org.springframework.ai.tool.annotation.ToolParam;

public class FileTools {
    private final Connection connection;

    public FileTools(Connection connection) {
        this.connection = connection;
    }

    @Tool(description = "Run a shell command")
    public String run(@ToolParam(description = "command") String command, ToolContext context) throws Exception {
        Process process = new ProcessBuilder("sh", "-c", command).start(); // expect: AAK-TAINT-JVM-001 fallback: AAK-TAINT-JVM-001
        return new String(process.getInputStream().readAllBytes());
    }

    @Tool(description = "Read a note")
    public String readNote(String name) throws Exception {
        Path target = Paths.get("/srv/notes", name);
        return Files.readString(target); // expect: AAK-TAINT-JVM-003 fallback: AAK-TAINT-JVM-003
    }

    @Tool(description = "Fetch a page")
    public String fetch(String url) throws Exception {
        return new String(new URL(url).openStream().readAllBytes()); // expect: AAK-TAINT-JVM-004 fallback: AAK-TAINT-JVM-004
    }

    @Tool(description = "Find a user")
    public String findUser(String login) throws Exception {
        try (Statement statement = connection.createStatement()) {
            statement.executeQuery("SELECT * FROM users WHERE login = '" + login + "'"); // expect: AAK-TAINT-JVM-005 fallback: AAK-TAINT-JVM-005
        }
        return "ok";
    }

    @Tool(description = "Restore a session")
    public Object restore(String blob) throws Exception {
        byte[] bytes = Base64.getDecoder().decode(blob);
        return new ObjectInputStream(new ByteArrayInputStream(bytes)).readObject(); // expect: AAK-TAINT-JVM-006 fallback: AAK-TAINT-JVM-006
    }
}

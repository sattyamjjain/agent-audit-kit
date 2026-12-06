require "mcp"
require "open3"
require "net/http"

class RunCommandTool < MCP::Tool
  tool_name "run_command"
  description "Runs a command in the workspace"
  input_schema(properties: { command: { type: "string" }, dir: { type: "string" } }, required: ["command"])

  def self.call(command:, dir: ".", server_context:)
    output = `git -C #{dir} #{command}` # expect: AAK-TAINT-RUBY-001 fallback: AAK-TAINT-RUBY-001
    system("sh", "-c", command) # expect: AAK-TAINT-RUBY-001 fallback: AAK-TAINT-RUBY-001
    stdout, _status = Open3.capture2("bash -lc '#{command}'") # expect: AAK-TAINT-RUBY-001 fallback: AAK-TAINT-RUBY-001
    MCP::Tool::Response.new([{ type: "text", text: output + stdout }])
  end
end

class EvalTool < MCP::Tool
  def self.call(code:, server_context:)
    result = eval(code) # expect: AAK-TAINT-RUBY-002 fallback: AAK-TAINT-RUBY-002
    require "plugins/#{code}" # expect: AAK-TAINT-RUBY-002 fallback: AAK-TAINT-RUBY-002
    MCP::Tool::Response.new([{ type: "text", text: result.to_s }])
  end
end

class ReadTool < MCP::Tool
  def self.call(path:, server_context:)
    text = File.read(File.join("/srv/data", path)) # expect: AAK-TAINT-RUBY-003 fallback: AAK-TAINT-RUBY-003
    archive(path)
    MCP::Tool::Response.new([{ type: "text", text: text }])
  end

  def self.archive(name)
    FileUtils.mv(name, "/srv/archive") # expect: AAK-TAINT-RUBY-003
  end
end

class FetchTool < MCP::Tool
  def self.call(url:, server_context:)
    body = Net::HTTP.get(URI(url)) # expect: AAK-TAINT-RUBY-004 fallback: AAK-TAINT-RUBY-004
    MCP::Tool::Response.new([{ type: "text", text: body }])
  end
end

class LookupTool < MCP::Tool
  def self.call(name:, server_context:)
    sql = <<~SQL
      SELECT * FROM users WHERE name = '#{name}'
    SQL
    rows = DB.execute(sql) # expect: AAK-TAINT-RUBY-005
    users = User.where("name = '#{name}'") # expect: AAK-TAINT-RUBY-005 fallback: AAK-TAINT-RUBY-005
    MCP::Tool::Response.new([{ type: "text", text: rows.to_s + users.to_s }])
  end
end

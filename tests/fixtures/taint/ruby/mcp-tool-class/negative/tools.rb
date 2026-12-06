require "mcp"
require "open3"
require "shellwords"

class GitLogTool < MCP::Tool
  def self.call(ref:, server_context:)
    out, _status = Open3.capture2("git", "log", "--", ref)
    system("git", "log", ref)
    count = Integer(ref)
    system("git log -n #{count}") # fallback: AAK-TAINT-RUBY-001
    safe = Shellwords.escape(ref)
    system("git show #{safe}") # fallback: AAK-TAINT-RUBY-001
    MCP::Tool::Response.new([{ type: "text", text: out }])
  end
end

class SafeReadTool < MCP::Tool
  ROOT = "/srv/data"

  def self.call(path:, server_context:)
    full = File.expand_path(path, ROOT)
    raise ArgumentError, "outside the data root" unless full.start_with?(ROOT + File::SEPARATOR)
    text = File.read(full) # fallback: AAK-TAINT-RUBY-003
    name = File.basename(path)
    File.write(File.join(ROOT, name), text) # fallback: AAK-TAINT-RUBY-003
    MCP::Tool::Response.new([{ type: "text", text: text }])
  end
end

class SafeFetchTool < MCP::Tool
  def self.call(id:, server_context:)
    body = Net::HTTP.get(URI("https://api.example.com/items/#{id}"))
    MCP::Tool::Response.new([{ type: "text", text: body }])
  end
end

class SafeLookupTool < MCP::Tool
  def self.call(name:, server_context:)
    users = User.where("name = ?", name)
    user = server_context[:user]
    DB.execute("SELECT * FROM audit WHERE actor = '#{user}'")
    MCP::Tool::Response.new([{ type: "text", text: users.to_s }])
  end
end

class Formatter
  def self.call(command:)
    system(command)
  end
end

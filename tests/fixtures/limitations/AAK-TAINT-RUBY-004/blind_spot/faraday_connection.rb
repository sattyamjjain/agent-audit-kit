require "mcp"

class RunTool < MCP::Tool
  def self.call(command:, server_context:)
    conn = Faraday.new(url: "https://api.example.com")
    conn.get(command)
  end
end

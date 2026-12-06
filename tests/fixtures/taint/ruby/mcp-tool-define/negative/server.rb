require "mcp"

ACTIONS = { "refresh" => :refresh, "clear" => :clear }.freeze

server = MCP::Server.new(name: "items")

server.define_tool(name: "list") do |args, server_context:|
  root = server_context[:root]
  entries = Dir.children(root)
  limit = args[:limit].to_i
  rows = DB.exec("SELECT * FROM items LIMIT #{limit}") # fallback: AAK-TAINT-RUBY-005
  action = ACTIONS.fetch(args[:action])
  Handlers.public_send(action) # fallback: AAK-TAINT-RUBY-002
  MCP::Tool::Response.new([{ type: "text", text: (entries + rows).to_s }])
end

other = Registry.define(name: "not-a-tool") do |args|
  system(args[:cmd])
end

class Rack::Attack
  # Throttle login attempts by email parameter
  throttle('limit logins per email', limit: 5, period: 60) do |req|
    if req.path == '/api/v1/auth' && req.post?
      # Normalize email to prevent case-based bypasses
      req.params['email'].to_s.downcase.presence
    end
  end

  # Throttle login attempts by IP
  throttle('limit logins per ip', limit: 20, period: 60) do |req|
    if req.path == '/api/v1/auth' && req.post?
      req.ip
    end
  end

  # Throttle admin key generation (more restrictive - expensive operation)
  throttle('api/admin_key_gen', limit: 3, period: 1.hour) do |req|
    if req.path =~ /\/api\/v1\/.*\/admin_key/ && req.post?
      req.ip
    end
  end

  # Block requests from IPs that make too many failed requests
  blocklist('block bad actors') do |req|
    # Block IPs that make 100 requests in 5 minutes
    Rack::Attack::Allow2Ban.filter(req.ip, maxretry: 100, findtime: 5.minutes, bantime: 1.hour) do
      # The count is incremented if the return value is truthy
      req.path == '/api/v1/auth' && req.post?
    end
  end

  # Customize response for throttled requests
  self.throttled_responder = lambda do |env|
    retry_after = env['rack.attack.match_data'][:period]
    [
      429,
      {'Content-Type' => 'application/json', 'Retry-After' => retry_after.to_s},
      [{error: 'Too many requests. Please try again later.'}.to_json]
    ]
  end
end

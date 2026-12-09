# Prediction: knpuniversity/oauth2-client-bundle v2.20.2 (commit 9ce4fcea) + league/oauth2-client 2.10.0

- **state**: yes. league generates a random `state` when none is given (https://github.com/thephpleague/oauth2-client/blob/25d240c6804f975909f8cdd131345949d8642535/src/Provider/AbstractProvider.php#L411-L415,
  #L431-L432); the bundle stores it in the session under `knpu.oauth2_client_state` unless the client is stateless
  (https://github.com/knpuniversity/oauth2-client-bundle/blob/9ce4fcea69dbbf4d19ee7368b8d623ec2d73d3c7/src/Client/OAuth2Client.php#L67-L75); `use_state` defaults to true
  (https://github.com/knpuniversity/oauth2-client-bundle/blob/9ce4fcea69dbbf4d19ee7368b8d623ec2d73d3c7/src/DependencyInjection/KnpUOAuth2ClientExtension.php#L357, #L297).
- **nonce**: no. The bundle and league's `GenericProvider` implement OAuth 2.0 only; no `nonce` is added to the
  authorization parameters (https://github.com/thephpleague/oauth2-client/blob/25d240c6804f975909f8cdd131345949d8642535/src/Provider/AbstractProvider.php#L411-L455) and no ID Token is validated.
- **PKCE**: no by default. `code_challenge` only when a `pkceMethod` is set (https://github.com/thephpleague/oauth2-client/blob/25d240c6804f975909f8cdd131345949d8642535/src/Provider/AbstractProvider.php#L434-L452;
  `GenericProvider::$pkceMethod = null`, https://github.com/thephpleague/oauth2-client/blob/25d240c6804f975909f8cdd131345949d8642535/src/Provider/GenericProvider.php#L84, #L217-L220); the bundle's PKCE
  variant is the separate `OAuth2PKCEClient` class, not used.
- **Client credentials**: in the body. `getAccessToken()` puts `client_id` and `client_secret` in the parameters
  (https://github.com/thephpleague/oauth2-client/blob/25d240c6804f975909f8cdd131345949d8642535/src/Provider/AbstractProvider.php#L634-L638) and the default `PostAuthOptionProvider` sends them as the
  form body (https://github.com/thephpleague/oauth2-client/blob/25d240c6804f975909f8cdd131345949d8642535/src/Provider/AbstractProvider.php#L157-L158; https://github.com/thephpleague/oauth2-client/blob/25d240c6804f975909f8cdd131345949d8642535/src/OptionProvider/PostAuthOptionProvider.php#L30-L39).
- **state check order**: `OAuth2Client::getAccessToken()` throws `InvalidStateException('Invalid state')` when the
  `state` query parameter is missing or differs from the stored value, before calling the provider's token request
  (https://github.com/knpuniversity/oauth2-client-bundle/blob/9ce4fcea69dbbf4d19ee7368b8d623ec2d73d3c7/src/Client/OAuth2Client.php#L93-L100 vs #L108-L111).

Prediction: no token request after a forged or removed state.

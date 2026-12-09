<?php
namespace App\Controller;

use KnpU\OAuth2ClientBundle\Client\ClientRegistry;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;

// Follows the README "Step 3) Use the Client Service" controller.
class KeycloakController extends AbstractController
{
    public function home(): Response
    {
        return new Response('<a href="/connect/keycloak">Log in with Keycloak</a>');
    }

    // Link to this controller to start the "connect" process
    public function connectAction(ClientRegistry $clientRegistry): Response
    {
        return $clientRegistry
            ->getClient('keycloak')
            ->redirect(['openid', 'email', 'profile']);
    }

    // redirect_route: the library checks state, then exchanges the code
    public function connectCheckAction(Request $request, ClientRegistry $clientRegistry): Response
    {
        $client = $clientRegistry->getClient('keycloak');
        try {
            $user = $client->fetchUser();
        } catch (\Exception $e) {
            return new Response('login failed: ' . $e->getMessage(), 401, ['Content-Type' => 'text/plain']);
        }
        $data = $user->toArray();
        $request->getSession()->migrate(true);
        $request->getSession()->set('user', $data['preferred_username'] ?? $user->getId());
        $request->getSession()->set('email', $data['email'] ?? '');
        return $this->redirect('/me');
    }

    public function me(Request $request): Response
    {
        $session = $request->getSession();
        if (!$session->get('user')) {
            return new Response('not logged in', 401, ['Content-Type' => 'text/plain']);
        }
        return new Response('LOGGED-IN as ' . $session->get('user') . ' <' . $session->get('email') . '>', 200, ['Content-Type' => 'text/plain']);
    }
}

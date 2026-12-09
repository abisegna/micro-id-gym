<?php
namespace App\Controller;

use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\HttpFoundation\Response;

class PageController extends AbstractController
{
    public function home(): Response
    {
        return new Response('<a href="/connect/keycloak">Log in with Keycloak</a>');
    }

    // protected by access_control (ROLE_USER)
    public function me(): Response
    {
        $user = $this->getUser();
        return new Response('LOGGED-IN as ' . $user->getUserIdentifier(), 200, ['Content-Type' => 'text/plain']);
    }
}

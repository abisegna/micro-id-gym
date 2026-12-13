<?php
// src/Controller/ApiController.php: the protected resource. The bearer token is validated by the auth0/symfony
// authorizer (auth0.authorizer) of the "api" firewall; no check is added here.
namespace App\Controller;

use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\Routing\Attribute\Route;

class ApiController extends AbstractController
{
    #[Route('/api/private', name: 'api_private')]
    public function private(): JsonResponse
    {
        return new JsonResponse(['resource' => 'private', 'user' => $this->getUser()?->getUserIdentifier(),
            'sdk' => \Auth0\SDK\Auth0::VERSION, 'wrapper' => \Auth0\Symfony\Service::VERSION]);
    }
}

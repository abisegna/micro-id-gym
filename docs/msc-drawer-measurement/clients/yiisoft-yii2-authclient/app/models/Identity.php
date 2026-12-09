<?php
namespace app\models;

use yii\base\BaseObject;
use yii\web\IdentityInterface;

// Session-only identity (no database): the id is the IdP username set at login.
class Identity extends BaseObject implements IdentityInterface
{
    private $_id;

    public function __construct($id, $config = [])
    {
        $this->_id = $id;
        parent::__construct($config);
    }

    public static function findIdentity($id) { return new static($id); }
    public static function findIdentityByAccessToken($token, $type = null) { return null; }
    public function getId() { return $this->_id; }
    public function getAuthKey() { return null; }
    public function validateAuthKey($authKey) { return false; }
}
